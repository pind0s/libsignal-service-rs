use base64::Engine;
use futures::{
    channel::{
        mpsc::{self, Sender},
        oneshot,
    },
    prelude::*,
};
use libsignal_provisioning::v1::RecvProvisionCiphertextState;
use prost::Message;
use rand::{CryptoRng, Rng};
use url::Url;

pub use crate::proto::ProvisionMessage;

use crate::{
    proto::{
        ProvisioningAddress, WebSocketRequestMessage, WebSocketResponseMessage,
    },
    provisioning::ProvisioningError,
    utils::BASE64_RELAXED,
    websocket::{self, SignalWebSocket},
};

pub struct ProvisioningPipe {
    ws: SignalWebSocket<websocket::Unidentified>,
    keys: RecvProvisionCiphertextState,
}

#[expect(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ProvisioningStep {
    Url(Url),
    Message(ProvisionMessage),
}

impl ProvisioningPipe {
    pub fn from_socket<R: Rng + CryptoRng>(
        ws: SignalWebSocket<websocket::Unidentified>,
        csprng: &mut R,
    ) -> Self {
        ProvisioningPipe {
            ws,
            keys: RecvProvisionCiphertextState::generate(csprng),
        }
    }

    /// Worker task that
    async fn run(
        self,
        mut sink: Sender<Result<ProvisioningStep, ProvisioningError>>,
    ) -> Result<(), mpsc::SendError> {
        let mut ws = self.ws.clone();
        let mut stream = ws
            .take_request_stream()
            .expect("web socket request handler not in use");
        while let Some((req, responder)) = stream.next().await {
            sink.send(self.process_request(req, responder)).await?;
        }
        ws.return_request_stream(stream);

        Ok(())
    }

    fn process_request(
        &self,
        request: WebSocketRequestMessage,
        responder: oneshot::Sender<WebSocketResponseMessage>,
    ) -> Result<ProvisioningStep, ProvisioningError> {
        let step = read_step(&self.keys, &request)?;
        // acknowledge
        responder
            .send(WebSocketResponseMessage {
                id: request.id,
                status: Some(200),
                message: Some("OK".into()),
                body: None,
                headers: vec![],
            })
            .map_err(|_| ProvisioningError::WsClosing)?;
        Ok(step)
    }

    pub fn stream(
        self,
    ) -> impl Stream<Item = Result<ProvisioningStep, ProvisioningError>> {
        let (sink, stream) = mpsc::channel(1);

        let stream = stream.map(Some);
        let runner = self.run(sink).map(|_| {
            tracing::info!("Sink closed, provisioning is done!");
            None
        });

        let combined = futures::stream::select(stream, runner.into_stream());
        combined.filter_map(|x| async { x })
    }
}

fn read_step(
    keys: &RecvProvisionCiphertextState,
    request: &WebSocketRequestMessage,
) -> Result<ProvisioningStep, ProvisioningError> {
    match (request.verb(), request.path()) {
        // step 1: we get a ProvisioningUUID that we need to build a
        // registration link
        ("PUT", "/v1/address") => {
            // TODO: This is most likely wrong, check the SD code
            let address = ProvisioningAddress::decode(request.body())?
                .address
                .ok_or(ProvisioningError::MissingUuid)?;

            let mut provisioning_url = Url::parse("sgnl://linkdevice")
                .map_err(|e| ProvisioningError::WsError {
                    reason: e.to_string(),
                })?;
            provisioning_url
                .query_pairs_mut()
                .append_pair("uuid", &address)
                .append_pair(
                    "pub_key",
                    &BASE64_RELAXED.encode(keys.public_key()),
                );
            Ok(ProvisioningStep::Url(provisioning_url))
        },
        // step 2: once the QR code is scanned by the (already
        // validated) main device
        // we get a ProvisionMessage, that contains a bunch of
        // useful things
        ("PUT", "/v1/message") => {
            let message = keys.decrypt_envelope(request.body())?;
            Ok(ProvisioningStep::Message(ProvisionMessage::decode(
                message.as_slice(),
            )?))
        },
        _ => Err(ProvisioningError::WsError {
            reason: "Incorrect request".into(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use libsignal_provisioning::v1::encrypt_provision_message;

    use super::*;
    use crate::proto::ProvisionEnvelope;

    fn step(
        keys: &RecvProvisionCiphertextState,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<ProvisioningStep, ProvisioningError> {
        let request = WebSocketRequestMessage {
            verb: Some("PUT".to_owned()),
            path: Some(path.to_owned()),
            body,
            ..Default::default()
        };
        read_step(keys, &request)
    }

    #[test]
    fn a_step_without_its_data_is_an_error() {
        let keys = RecvProvisionCiphertextState::generate(&mut rand::rng());
        for body in [None, Some(vec![])] {
            assert_matches!(
                step(&keys, "/v1/address", body.clone()),
                Err(ProvisioningError::MissingUuid)
            );
            assert_matches!(
                step(&keys, "/v1/message", body),
                Err(ProvisioningError::Encryption(_))
            );
        }
    }

    #[test]
    fn what_the_phone_sends_is_read_and_an_error_if_cut_short() {
        let mut rng = rand::rng();
        let keys = RecvProvisionCiphertextState::generate(&mut rng);
        let sent = ProvisionMessage {
            number: Some("+15550100".to_owned()),
            ..Default::default()
        };
        let envelope = encrypt_provision_message(
            &mut rng,
            &keys.public_key(),
            &sent.encode_to_vec(),
        )
        .unwrap();
        let received = step(&keys, "/v1/message", Some(envelope.clone()));
        assert_matches!(
            received,
            Ok(ProvisioningStep::Message(message)) if message == sent
        );

        let envelope = ProvisionEnvelope::decode(&envelope[..]).unwrap();
        for length in 0..envelope.body().len() {
            let cut = ProvisionEnvelope {
                body: Some(envelope.body()[..length].to_vec()),
                ..envelope.clone()
            };
            assert_matches!(
                step(&keys, "/v1/message", Some(cut.encode_to_vec())),
                Err(ProvisioningError::Encryption(_))
            );
        }
    }
}
