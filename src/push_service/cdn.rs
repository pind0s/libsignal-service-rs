use std::{
    collections::HashMap,
    io::{self, Read, SeekFrom},
    time::Duration,
};

use bytes::Bytes;
use futures::stream;
use prost::Message;
use reqwest::{
    header::{CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE},
    multipart::Part,
    Body, Method, RequestBuilder, Response, StatusCode,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{sync::watch, task::spawn_blocking};
use tracing::trace;
use url::Url;

use crate::{
    attachment_cipher::decrypt_in_place,
    configuration::Endpoint,
    prelude::AttachmentIdentifier,
    proto::{AttachmentPointer, Pack},
    push_service::HttpAuthOverride,
    sticker_cipher::derive_key,
};

use super::{PushService, ServiceError};

const UPLOAD_CHUNK_SIZE: usize = 64 * 1024;
/// Signal's apps make stickers of 300 KiB at most.
const MAX_STICKER_SIZE: u64 = 1024 * 1024;
/// As in Signal's apps.
const MAX_AVATAR_SIZE: u64 = 10 * 1024 * 1024;

#[derive(Debug, serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentV2UploadAttributes {
    key: String,
    credential: String,
    acl: String,
    algorithm: String,
    date: String,
    policy: String,
    signature: String,
}

impl From<crate::proto::AvatarUploadAttributes>
    for AttachmentV2UploadAttributes
{
    fn from(form: crate::proto::AvatarUploadAttributes) -> Self {
        Self {
            key: form.key,
            credential: form.credential,
            acl: form.acl,
            algorithm: form.algorithm,
            date: form.date,
            policy: form.policy,
            signature: form.signature,
        }
    }
}

#[derive(Debug)]
pub struct AttachmentUploadForm {
    pub cdn: u32,
    pub key: String,
    pub headers: HashMap<String, String>,
    pub signed_upload_location: Url,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDigest {
    pub digest: Vec<u8>,
    pub incremental_digest: Option<Vec<u8>>,
    pub incremental_mac_chunk_size: u64,
}

#[derive(Debug)]
pub struct ResumeInfo {
    pub content_range: Option<String>,
    pub content_start: u64,
}

/// How long an upload may go without a new piece being taken. One can stand
/// for several hundred KB in buffers, minutes on a slow network.
const UPLOAD_STALL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// A body that tells each time a piece of it is taken to be sent.
fn upload_body(content: Vec<u8>) -> (Body, watch::Receiver<()>) {
    let (moved, progress) = watch::channel(());
    let mut content = Bytes::from(content);
    let chunks = std::iter::from_fn(move || {
        if content.is_empty() {
            return None;
        }
        moved.send_replace(());
        let size = content.len().min(UPLOAD_CHUNK_SIZE);
        Some(Ok::<_, io::Error>(content.split_to(size)))
    });
    (Body::wrap_stream(stream::iter(chunks)), progress)
}

impl PushService {
    /// Takes as long as the body from `upload_body` keeps moving.
    async fn send_upload(
        &self,
        request: RequestBuilder,
        mut progress: watch::Receiver<()>,
    ) -> Result<Response, ServiceError> {
        let mut response = self.upload_client.execute(request.build()?);
        loop {
            tokio::select! {
                biased;
                response = &mut response => return Ok(response?),
                // Fails once all is taken, which leaves the time to answer.
                Ok(()) = progress.changed() => {},
                () = tokio::time::sleep(UPLOAD_STALL_TIMEOUT) => {
                    return Err(ServiceError::Timeout {
                        reason: "upload stalled",
                    });
                },
            }
        }
    }

    /// Download an attachment and decrypt it. Fails with
    /// [`ServiceError::AttachmentTooLarge`] if it's larger than `limit`, and
    /// with [`ServiceError::MacError`] if it isn't what its sender uploaded.
    pub async fn get_attachment(
        &self,
        ptr: &AttachmentPointer,
        limit: u64,
    ) -> Result<Vec<u8>, ServiceError> {
        // Its sender says so, which spares the download.
        if u64::from(ptr.size()) > limit {
            return Err(ServiceError::AttachmentTooLarge);
        }
        let path = match ptr.attachment_identifier.as_ref() {
            Some(AttachmentIdentifier::CdnId(id)) => {
                format!("attachments/{}", id)
            },
            Some(AttachmentIdentifier::CdnKey(key)) => {
                format!("attachments/{}", key)
            },
            None => {
                return Err(ServiceError::InvalidFrame {
                    reason: "no attachment identifier in pointer",
                });
            },
        };
        // Padding adds a twentieth at most, and encryption a bit more.
        let limit = limit + limit / 20 + 1024;
        let endpoint = Endpoint::cdn(ptr.cdn_number(), path);
        let file = self.download(endpoint, limit).await?;

        let ptr = ptr.clone();
        // A big file would hold up everything else on this thread.
        spawn_blocking(move || open_attachment(&ptr, file))
            .await
            .expect("opening it doesn't panic")
    }

    pub async fn get_sticker_pack(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<Pack, ServiceError> {
        let manifest = self
            .get_from_sticker_pack(pack_id, pack_key, "manifest.proto")
            .await?;
        Ok(Pack::decode(manifest.as_slice())?)
    }

    pub async fn get_sticker(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
        sticker_id: u32,
    ) -> Result<Vec<u8>, ServiceError> {
        let name = format!("full/{sticker_id}");
        self.get_from_sticker_pack(pack_id, pack_key, &name).await
    }

    async fn get_from_sticker_pack(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
        name: &str,
    ) -> Result<Vec<u8>, ServiceError> {
        let path = format!("/stickers/{}/{name}", hex::encode(pack_id));
        let mut file = self
            .download(Endpoint::cdn(0, path), MAX_STICKER_SIZE)
            .await?;
        decrypt_in_place(derive_key(pack_key)?, &mut file)?;
        Ok(file)
    }

    /// The avatar of a profile or a group, still encrypted.
    pub async fn get_avatar(
        &self,
        path: &str,
    ) -> Result<Vec<u8>, ServiceError> {
        self.download(Endpoint::cdn(0, path), MAX_AVATAR_SIZE).await
    }

    #[tracing::instrument(skip(self))]
    async fn download(
        &self,
        endpoint: Endpoint<'_>,
        limit: u64,
    ) -> Result<Vec<u8>, ServiceError> {
        let mut response = self
            .request(
                Method::GET,
                endpoint,
                HttpAuthOverride::Unidentified, // CDN requests are always without authentication
            )?
            .send()
            .await?
            .error_for_status()?;
        let mut file = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if (file.len() + chunk.len()) as u64 > limit {
                return Err(ServiceError::AttachmentTooLarge);
            }
            file.extend_from_slice(&chunk);
        }
        Ok(file)
    }

    #[tracing::instrument(skip(self), level=tracing::Level::TRACE)]
    pub(crate) async fn get_attachment_resumable_upload_url(
        &mut self,
        attachment_upload_form: &AttachmentUploadForm,
    ) -> Result<Url, ServiceError> {
        let mut request = self.request(
            Method::POST,
            Endpoint::Absolute(
                attachment_upload_form.signed_upload_location.clone(),
            ),
            HttpAuthOverride::Unidentified,
        )?;

        for (key, value) in &attachment_upload_form.headers {
            request = request.header(key, value);
        }
        request = request.header(CONTENT_LENGTH, "0");

        if attachment_upload_form.cdn == 2 {
            request = request.header(CONTENT_TYPE, "application/octet-stream");
        } else if attachment_upload_form.cdn == 3 {
            request = request
                .header("Upload-Defer-Length", "1")
                .header("Tus-Resumable", "1.0.0");
        } else {
            return Err(ServiceError::UnknownCdnVersion(
                attachment_upload_form.cdn,
            ));
        };

        Ok(request
            .send()
            .await?
            .error_for_status()?
            .headers()
            .get("location")
            .ok_or(ServiceError::InvalidFrame {
                reason: "missing location header in HTTP response",
            })?
            .to_str()
            .map_err(|_| ServiceError::InvalidFrame {
                reason: "invalid location header bytes in HTTP response",
            })?
            .parse()?)
    }

    #[tracing::instrument(skip(self))]
    async fn get_attachment_resume_info_cdn2(
        &mut self,
        resumable_url: &Url,
        content_length: u64,
    ) -> Result<ResumeInfo, ServiceError> {
        let response = self
            .request(
                Method::PUT,
                Endpoint::cdn_url(2, resumable_url),
                HttpAuthOverride::Unidentified,
            )?
            .header(CONTENT_RANGE, format!("bytes */{content_length}"))
            .send()
            .await?
            .error_for_status()?;

        let status = response.status();

        if status.is_success() {
            Ok(ResumeInfo {
                content_range: None,
                content_start: content_length,
            })
        } else if status == StatusCode::PERMANENT_REDIRECT {
            let offset =
                match response.headers().get(RANGE) {
                    Some(range) => range
                        .to_str()
                        .map_err(|_| ServiceError::InvalidFrame {
                            reason: "invalid format for Range HTTP header",
                        })?
                        .split('-')
                        .nth(1)
                        .ok_or(ServiceError::InvalidFrame {
                            reason:
                                "invalid value format for Range HTTP header",
                        })?
                        .parse::<u64>()
                        .map_err(|_| ServiceError::InvalidFrame {
                            reason:
                                "invalid number format for Range HTTP header",
                        })?
                        + 1,
                    None => 0,
                };

            Ok(ResumeInfo {
                content_range: Some(format!(
                    "bytes {}-{}/{}",
                    offset,
                    content_length - 1,
                    content_length
                )),
                content_start: offset,
            })
        } else {
            Err(ServiceError::InvalidFrame {
                reason: "failed to get resumable upload data from CDN2",
            })
        }
    }

    #[tracing::instrument(skip(self))]
    async fn get_attachment_resume_info_cdn3(
        &mut self,
        resumable_url: &Url,
        headers: &HashMap<String, String>,
    ) -> Result<ResumeInfo, ServiceError> {
        let mut request = self
            .request(
                Method::HEAD,
                Endpoint::cdn_url(3, resumable_url),
                HttpAuthOverride::Unidentified,
            )?
            .header("Tus-Resumable", "1.0.0");

        for (key, value) in headers {
            request = request.header(key, value);
        }

        let response = request.send().await?.error_for_status()?;

        let upload_offset = response
            .headers()
            .get("upload-offset")
            .ok_or(ServiceError::InvalidFrame {
                reason: "no Upload-Offset header in response",
            })?
            .to_str()
            .map_err(|_| ServiceError::InvalidFrame {
                reason: "invalid upload-offset header bytes in HTTP response",
            })?
            .parse()
            .map_err(|_| ServiceError::InvalidFrame {
                reason: "invalid integer value for Upload-Offset header",
            })?;

        Ok(ResumeInfo {
            content_range: None,
            content_start: upload_offset,
        })
    }

    /// Upload attachment
    ///
    /// Returns attachment ID and the attachment digest
    #[tracing::instrument(skip(self, headers, content))]
    pub(crate) async fn upload_attachment_v4(
        &mut self,
        cdn_id: u32,
        resumable_url: &Url,
        content_length: u64,
        headers: HashMap<String, String>,
        content: impl std::io::Read + std::io::Seek + Send,
    ) -> Result<AttachmentDigest, ServiceError> {
        if cdn_id == 2 {
            self.upload_to_cdn2(resumable_url, content_length, content)
                .await
        } else {
            self.upload_to_cdn3(
                resumable_url,
                &headers,
                content_length,
                content,
            )
            .await
        }
    }

    /// Returns the key the server chose, which is where the file is.
    #[tracing::instrument(skip_all)]
    pub(crate) async fn upload_to_cdn0(
        &self,
        upload_attributes: AttachmentV2UploadAttributes,
        content: Vec<u8>,
    ) -> Result<String, ServiceError> {
        let content_length = content.len() as u64;
        let (body, progress) = upload_body(content);
        let key = upload_attributes.key.clone();

        // Amazon S3 expects multipart fields in a very specific order
        // DO NOT CHANGE THIS (or do it, but feel the wrath of the gods)
        let form = reqwest::multipart::Form::new()
            .text("acl", upload_attributes.acl)
            .text("key", upload_attributes.key)
            .text("policy", upload_attributes.policy)
            .text("Content-Type", "application/octet-stream")
            .text("x-amz-algorithm", upload_attributes.algorithm)
            .text("x-amz-credential", upload_attributes.credential)
            .text("x-amz-date", upload_attributes.date)
            .text("x-amz-signature", upload_attributes.signature)
            .part(
                "file",
                Part::stream_with_length(body, content_length)
                    .mime_str("application/octet-stream")?
                    .file_name("file"),
            );

        let request = self
            .request(
                Method::POST,
                Endpoint::cdn(0, ""),
                HttpAuthOverride::Unidentified,
            )?
            .multipart(form);
        self.send_upload(request, progress)
            .await?
            .error_for_status()?;

        Ok(key)
    }

    #[tracing::instrument(skip(self, content))]
    async fn upload_to_cdn2(
        &mut self,
        resumable_url: &Url,
        content_length: u64,
        mut content: impl std::io::Read + std::io::Seek + Send,
    ) -> Result<AttachmentDigest, ServiceError> {
        let resume_info = self
            .get_attachment_resume_info_cdn2(resumable_url, content_length)
            .await?;

        let mut digester =
            crate::digeststream::DigestingReader::new(&mut content);

        let mut buf = Vec::new();
        digester.read_to_end(&mut buf)?;

        trace!("digested content");

        let mut request = self.request(
            Method::PUT,
            Endpoint::cdn_url(2, resumable_url),
            HttpAuthOverride::Unidentified,
        )?;

        if let Some(content_range) = resume_info.content_range {
            request = request.header(CONTENT_RANGE, content_range);
        }

        request = request.header(CONTENT_LENGTH, buf.len());
        let (body, progress) = upload_body(buf);
        self.send_upload(request.body(body), progress)
            .await?
            .error_for_status()?;

        Ok(AttachmentDigest {
            digest: digester.finalize(),
            incremental_digest: None,
            incremental_mac_chunk_size: 0,
        })
    }

    #[tracing::instrument(skip(self, content))]
    async fn upload_to_cdn3(
        &mut self,
        resumable_url: &Url,
        headers: &HashMap<String, String>,
        content_length: u64,
        mut content: impl std::io::Read + std::io::Seek + Send,
    ) -> Result<AttachmentDigest, ServiceError> {
        let resume_info = self
            .get_attachment_resume_info_cdn3(resumable_url, headers)
            .await?;

        trace!(?resume_info, "got resume info");

        if resume_info.content_start == content_length {
            let mut digester =
                crate::digeststream::DigestingReader::new(&mut content);
            let mut buf = Vec::new();
            digester.read_to_end(&mut buf)?;
            return Ok(AttachmentDigest {
                digest: digester.finalize(),
                incremental_digest: None,
                incremental_mac_chunk_size: 0,
            });
        }

        let mut digester =
            crate::digeststream::DigestingReader::new(&mut content);
        digester.seek(SeekFrom::Start(resume_info.content_start))?;

        let mut buf = Vec::new();
        digester.read_to_end(&mut buf)?;

        trace!("digested content");

        let mut request = self.request(
            Method::PATCH,
            Endpoint::cdn(3, resumable_url.path()),
            HttpAuthOverride::Unidentified,
        )?;

        for (key, value) in headers {
            request = request.header(key, value);
        }

        request = request
            .header("Tus-Resumable", "1.0.0")
            .header("Upload-Offset", resume_info.content_start)
            .header("Upload-Length", buf.len())
            .header(CONTENT_LENGTH, buf.len())
            .header(CONTENT_TYPE, "application/offset+octet-stream");
        let (body, progress) = upload_body(buf);
        self.send_upload(request.body(body), progress)
            .await?
            .error_for_status()?;

        trace!("attachment uploaded");

        Ok(AttachmentDigest {
            digest: digester.finalize(),
            incremental_digest: None,
            incremental_mac_chunk_size: 0,
        })
    }
}

fn open_attachment(
    ptr: &AttachmentPointer,
    mut file: Vec<u8>,
) -> Result<Vec<u8>, ServiceError> {
    if Sha256::digest(&file)[..] != *ptr.digest() {
        return Err(ServiceError::MacError);
    }
    let key = ptr.key().try_into().map_err(|_| ServiceError::MacError)?;
    decrypt_in_place(key, &mut file)?;
    // What comes after it is padding.
    file.truncate(ptr.size() as usize);
    Ok(file)
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpSocket, TcpStream},
    };

    use super::*;
    use crate::{
        attachment_cipher::encrypt_in_place, configuration::SignalServers,
    };

    const STEP: usize = 4 * 1024 * 1024;
    const LENGTH: usize = 8 * STEP;

    /// A server that takes in little ahead of what it reads.
    fn listen() -> TcpListener {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(64 * 1024).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        socket.listen(1).unwrap()
    }

    async fn upload(listener: &TcpListener) -> Result<Response, ServiceError> {
        let service = PushService::new(SignalServers::Staging, None, "test");
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (body, progress) = upload_body(vec![0; LENGTH]);
        let request = service
            .upload_client
            .put(url)
            .header(CONTENT_LENGTH, LENGTH)
            .body(body);
        service.send_upload(request, progress).await
    }

    async fn read(socket: &mut TcpStream, length: usize) {
        socket.read_exact(&mut vec![0; length]).await.unwrap();
        // Lets the client send more, and notice that it did.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    async fn pass(duration: Duration) {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn a_download_stops_at_its_limit_and_a_refused_one_says_so() {
        let service = PushService::new(SignalServers::Staging, None, "test");
        let download = async |answer: &str, limit| {
            let listener = listen();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let serve = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                read(&mut socket, 1).await;
                socket.write_all(answer.as_bytes()).await.unwrap();
                socket
            };
            let endpoint = Endpoint::Absolute(url.parse().unwrap());
            tokio::join!(service.download(endpoint, limit), serve).0
        };
        let file = "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nfile";
        assert_eq!(download(file, 4).await.unwrap(), b"file");
        assert!(matches!(
            download(file, 3).await,
            Err(ServiceError::AttachmentTooLarge)
        ));
        let gone = "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n";
        assert!(matches!(
            download(gone, 4).await,
            Err(ServiceError::UnhandledResponseCode {
                status: StatusCode::NOT_FOUND,
                ..
            })
        ));
    }

    #[test]
    fn an_attachment_opens_only_if_it_is_what_its_sender_uploaded() {
        let mut file = b"photo and padding".to_vec();
        encrypt_in_place([1; 16], [2; 64], &mut file);
        let ptr = AttachmentPointer {
            key: Some(vec![2; 64]),
            digest: Some(Sha256::digest(&file).to_vec()),
            size: Some(5),
            ..Default::default()
        };
        assert_eq!(open_attachment(&ptr, file.clone()).unwrap(), b"photo");

        let of_another = AttachmentPointer {
            digest: Some(vec![3; 32]),
            ..ptr
        };
        assert!(matches!(
            open_attachment(&of_another, file),
            Err(ServiceError::MacError)
        ));
    }

    #[tokio::test]
    async fn an_upload_takes_as_long_as_it_keeps_moving() {
        let listener = listen();
        let serve = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            for _ in 0..8 {
                read(&mut socket, STEP).await;
                pass(UPLOAD_STALL_TIMEOUT / 2).await;
            }
            let response = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
            socket.write_all(response).await.unwrap();
            socket
        };
        let (response, _socket) = tokio::join!(upload(&listener), serve);
        assert_eq!(response.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn an_upload_that_stalls_is_given_up() {
        let listener = listen();
        let serve = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            read(&mut socket, STEP).await;
            pass(UPLOAD_STALL_TIMEOUT).await;
            socket
        };
        let (response, _socket) = tokio::join!(upload(&listener), serve);
        let error = response.unwrap_err();
        assert!(matches!(error, ServiceError::Timeout { .. }), "{error}");
    }

    #[tokio::test]
    async fn an_upload_without_an_answer_is_given_up() {
        let listener = listen();
        let serve = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            read(&mut socket, LENGTH).await;
            pass(UPLOAD_STALL_TIMEOUT).await;
            socket
        };
        let (response, _socket) = tokio::join!(upload(&listener), serve);
        let error = response.unwrap_err();
        assert!(matches!(error, ServiceError::Timeout { .. }), "{error}");
    }
}
