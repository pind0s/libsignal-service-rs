//! Reads the archive of the message history that our phone makes for a newly
//! linked device.

use std::{io, path::PathBuf};

use futures::{executor::block_on, io::BufReader};
use libsignal_account_keys::BackupKey;
use libsignal_core::Aci;
use libsignal_message_backup::{
    frame::{FileReaderFactory, FramesReader, ReaderFactory, ValidationError},
    key::MessageBackupKey,
    parse::VarintDelimitedReader,
};
use prost::{DecodeError, Message};

use crate::{
    prelude::AttachmentIdentifier,
    proto::{
        backup::{
            file_pointer::locator_info::IntegrityCheck, BackupInfo,
            FilePointer, Frame,
        },
        AttachmentPointer,
    },
};

const VERSION: u64 = 1;

#[derive(Debug, thiserror::Error)]
pub enum MessageBackupError {
    #[error("can't read the archive: {0}")]
    Io(#[from] io::Error),
    #[error("the archive is damaged, or made with another key")]
    Damaged,
    #[error("the archive has the unsupported version {0}")]
    UnsupportedVersion(u64),
    #[error("the archive's info doesn't parse: {0}")]
    InvalidInfo(DecodeError),
    /// The only error after which more frames can come.
    #[error("a frame doesn't parse: {0}")]
    InvalidFrame(DecodeError),
}

impl From<ValidationError> for MessageBackupError {
    fn from(error: ValidationError) -> Self {
        match error {
            ValidationError::Io(error) => error.into(),
            _ => Self::Damaged,
        }
    }
}

type FileReader =
    BufReader<<FileReaderFactory<PathBuf> as ReaderFactory>::Reader>;

/// libsignal reads 16 bytes at a time, too slow without a buffer.
struct BufferedFile(FileReaderFactory<PathBuf>);

impl ReaderFactory for BufferedFile {
    type Reader = FileReader;

    fn make_reader(&mut self) -> io::Result<FileReader> {
        let file = self.0.make_reader()?;
        Ok(BufReader::with_capacity(64 * 1024, file))
    }
}

/// An archive's frames, read one by one from its file.
///
/// They are all authentic, as `open` checks the whole file. Reading blocks, and
/// has to stay on one thread.
#[derive(derive_more::Debug)]
pub struct MessageBackup {
    info: BackupInfo,
    #[debug(ignore)]
    frames: VarintDelimitedReader<FramesReader<FileReader>>,
}

impl MessageBackup {
    /// Takes the key the phone sent when it linked this device. Reads the
    /// whole file once to check it.
    pub fn open(
        path: impl Into<PathBuf>,
        aci: Aci,
        ephemeral_backup_key: &[u8; 32],
    ) -> Result<Self, MessageBackupError> {
        let key: BackupKey = BackupKey(*ephemeral_backup_key);
        let id = key.derive_backup_id(&aci);
        let key = MessageBackupKey::derive(&key, &id, None);
        let file = BufferedFile(FileReaderFactory { path: path.into() });
        let frames = block_on(FramesReader::new(&key, file))?;
        let mut frames = VarintDelimitedReader::new(frames);

        let info =
            block_on(frames.read_next())?.ok_or(MessageBackupError::Damaged)?;
        let info = BackupInfo::decode(&*info)
            .map_err(MessageBackupError::InvalidInfo)?;
        if info.version != VERSION {
            return Err(MessageBackupError::UnsupportedVersion(info.version));
        }
        Ok(Self { info, frames })
    }

    pub fn info(&self) -> &BackupInfo {
        &self.info
    }
}

impl Iterator for MessageBackup {
    type Item = Result<Frame, MessageBackupError>;

    fn next(&mut self) -> Option<Self::Item> {
        Some(match block_on(self.frames.read_next()).transpose()? {
            Ok(frame) => {
                Frame::decode(&*frame).map_err(MessageBackupError::InvalidFrame)
            },
            Err(error) => Err(error.into()),
        })
    }
}

impl FilePointer {
    /// The file on the transit CDN, and the hash of its plain content for
    /// [`PushService::get_attachment`][crate::push_service::PushService::get_attachment].
    /// The pointer has no `attachment_identifier` if the file isn't there.
    pub fn into_attachment_pointer(
        self,
    ) -> (AttachmentPointer, Option<Vec<u8>>) {
        let locator = self.locator_info.unwrap_or_default();
        let (digest, plaintext_hash) = match locator.integrity_check {
            Some(IntegrityCheck::EncryptedDigest(digest)) => {
                (Some(digest), None)
            },
            Some(IntegrityCheck::PlaintextHash(hash)) => (None, Some(hash)),
            None => (None, None),
        };
        let pointer = AttachmentPointer {
            attachment_identifier: locator
                .transit_cdn_key
                .filter(|key| !key.is_empty())
                .map(AttachmentIdentifier::CdnKey),
            cdn_number: locator.transit_cdn_number,
            upload_timestamp: locator.transit_tier_upload_timestamp,
            key: Some(locator.key),
            digest,
            size: Some(locator.size),
            content_type: self.content_type,
            incremental_mac: self.incremental_mac,
            chunk_size: self.incremental_mac_chunk_size,
            file_name: self.file_name,
            width: self.width,
            height: self.height,
            caption: self.caption,
            blur_hash: self.blur_hash,
            audio_waveform: self.audio_waveform,
            audio_duration_seconds: self.audio_duration_seconds,
            ..Default::default()
        };
        (pointer, plaintext_hash)
    }
}

#[cfg(test)]
mod tests {
    use std::{assert_matches, io::Write};

    use flate2::{write::GzEncoder, Compression};
    use tempfile::NamedTempFile;

    use super::*;
    use crate::{
        attachment_cipher::encrypt_in_place,
        proto::backup::{frame::Item, StickerPack},
    };

    const KEY: [u8; 32] = [1; 32];

    fn aci() -> Aci {
        Aci::from_uuid_bytes([3; 16])
    }

    fn info() -> BackupInfo {
        BackupInfo {
            version: VERSION,
            ..Default::default()
        }
    }

    fn frame(size: usize) -> Frame {
        Frame {
            item: Some(Item::InstalledStickerPack(StickerPack {
                pack_id: vec![4; size],
                pack_key: vec![5; 32],
            })),
        }
    }

    fn archive(info: BackupInfo, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        gzip.write_all(&info.encode_length_delimited_to_vec())
            .unwrap();
        for frame in frames {
            let mut length = Vec::new();
            prost::encode_length_delimiter(frame.len(), &mut length).unwrap();
            gzip.write_all(&length).unwrap();
            gzip.write_all(frame).unwrap();
        }
        let mut archive = gzip.finish().unwrap();
        // Phones hide the real size.
        archive.extend([0; 100]);

        let key: BackupKey = BackupKey(KEY);
        let id = key.derive_backup_id(&aci());
        let key = MessageBackupKey::derive(&key, &id, None);
        let key = [key.aes_key, key.hmac_key].concat().try_into().unwrap();
        encrypt_in_place([6; 16], key, &mut archive);
        archive
    }

    fn open(
        archive: &[u8],
        key: [u8; 32],
    ) -> Result<MessageBackup, MessageBackupError> {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(archive).unwrap();
        MessageBackup::open(file.path(), aci(), &key)
    }

    #[test]
    fn a_frame_that_does_not_parse_can_be_skipped() {
        let frames = [
            frame(16).encode_to_vec(),
            vec![0xff],
            frame(200_000).encode_to_vec(),
        ];
        let archive = archive(info(), &frames);
        let mut backup = open(&archive, KEY).unwrap();
        assert_eq!(*backup.info(), info());
        assert_eq!(backup.next().unwrap().unwrap(), frame(16));
        assert_matches!(
            backup.next(),
            Some(Err(MessageBackupError::InvalidFrame(_)))
        );
        assert_eq!(backup.next().unwrap().unwrap(), frame(200_000));
        assert_matches!(backup.next(), None);
    }

    #[test]
    fn a_damaged_archive_or_a_wrong_key_is_refused() {
        let mut archive = archive(info(), &[frame(16).encode_to_vec()]);
        assert_matches!(
            open(&archive, [9; 32]),
            Err(MessageBackupError::Damaged)
        );
        archive[40] ^= 1;
        assert_matches!(open(&archive, KEY), Err(MessageBackupError::Damaged));
    }

    #[test]
    fn an_archive_of_a_newer_version_is_told_apart() {
        let newer = BackupInfo {
            version: VERSION + 1,
            ..info()
        };
        assert_matches!(
            open(&archive(newer, &[]), KEY),
            Err(MessageBackupError::UnsupportedVersion(2))
        );
    }
}
