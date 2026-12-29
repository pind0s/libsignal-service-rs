use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;
use std::mem;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use std::future::Future;

use bytes::Bytes;
use futures::channel::oneshot::Canceled;
use futures::channel::{mpsc, oneshot};
use futures::future::BoxFuture;
use futures::prelude::*;
use futures::stream::FuturesUnordered;
use reqwest::Method;
use reqwest_websocket::WebSocket;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::debug;

use crate::configuration::SignalServers;
use crate::grpc::GrpcChannels;
use crate::proto::{
    web_socket_message, WebSocketMessage, WebSocketRequestMessage,
    WebSocketResponseMessage,
};
use crate::push_service::{self, ServiceError};

pub mod account;
mod attachments;
pub mod calling;
#[cfg(feature = "cdsi")]
pub mod directory;
pub mod keys;
pub mod linking;
pub mod profile;
pub mod registration;
mod request;
mod sender;
pub mod usernames;

pub use request::WebSocketRequestMessageBuilder;

/// Signal's server closes a websocket after 90 s without a word from us, who send one every 30 s.
const CLOSED_BY_SERVER_AFTER: Duration = Duration::from_secs(120);

type RequestStreamItem = (
    WebSocketRequestMessage,
    oneshot::Sender<WebSocketResponseMessage>,
);

pub struct SignalRequestStream {
    inner: mpsc::UnboundedReceiver<RequestStreamItem>,
}

impl Stream for SignalRequestStream {
    type Item = RequestStreamItem;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let inner = &mut self.inner;
        futures::pin_mut!(inner);
        Stream::poll_next(inner, cx)
    }
}

#[derive(Debug, Clone)]
pub struct Identified;

#[derive(Debug, Clone)]
pub struct Unidentified;

pub trait WebSocketType: 'static {}

impl WebSocketType for Identified {}

impl WebSocketType for Unidentified {}

/// A dispatching web socket client for the Signal web socket API.
///
/// This structure can be freely cloned, since this acts as a *facade* for multiple entry and exit
/// points.
#[derive(Clone)]
pub struct SignalWebSocket<C: WebSocketType> {
    _type: PhantomData<C>,
    servers: SignalServers,
    grpc: GrpcChannels,
    inner: Arc<Mutex<SignalWebSocketInner>>,
    request_sink: mpsc::Sender<(
        WebSocketRequestMessage,
        oneshot::Sender<Result<WebSocketResponseMessage, ServiceError>>,
    )>,
}

struct SignalWebSocketInner {
    stream: Option<SignalRequestStream>,
}

struct SignalWebSocketProcess {
    /// Whether to enable keep-alive or not (and send a request to this path)
    keep_alive_path: String,

    /// Receives requests from the application, which we forward to Signal.
    requests: mpsc::Receiver<(
        WebSocketRequestMessage,
        oneshot::Sender<Result<WebSocketResponseMessage, ServiceError>>,
    )>,
    /// Signal's requests should go in here, to be delivered to the application.
    request_sink: mpsc::UnboundedSender<RequestStreamItem>,

    outgoing_requests: HashMap<
        u64,
        oneshot::Sender<Result<WebSocketResponseMessage, ServiceError>>,
    >,

    outgoing_keep_alive_set: HashSet<u64>,

    outgoing_responses: FuturesUnordered<
        BoxFuture<'static, Result<WebSocketResponseMessage, Canceled>>,
    >,

    ws: WebSocket,
}

impl SignalWebSocketProcess {
    async fn process_frame(
        &mut self,
        frame: Bytes,
    ) -> Result<(), ServiceError> {
        use prost::Message;
        let msg = WebSocketMessage::decode(frame)?;
        tracing::trace!(?msg, "decoded WebSocketMessage");

        use web_socket_message::Type;
        match (msg.r#type(), msg.request, msg.response) {
            (Type::Unknown, _, _) => Err(ServiceError::InvalidFrame {
                reason: "unknown frame type",
            }),
            (Type::Request, Some(request), _) => {
                let (sink, recv) = oneshot::channel();
                tracing::trace!("sending request with body");
                self.request_sink.send((request, sink)).await.map_err(
                    |_| ServiceError::WsClosing {
                        reason: "request handler failed",
                    },
                )?;
                self.outgoing_responses.push(Box::pin(recv));

                Ok(())
            },
            (Type::Request, None, _) => Err(ServiceError::InvalidFrame {
                reason: "type was request, but does not contain request",
            }),
            (Type::Response, _, Some(response)) => {
                if let Some(id) = response.id {
                    if let Some(responder) = self.outgoing_requests.remove(&id)
                    {
                        if responder.send(Ok(response)).is_err() {
                            tracing::warn!(
                                "Could not deliver response for id {id}"
                            );
                        }
                    } else if let Some(_x) =
                        self.outgoing_keep_alive_set.take(&id)
                    {
                        let status = reqwest::StatusCode::from_u16(
                            response.status() as _,
                        )
                        .map_err(|e| {
                            ServiceError::IO(std::io::Error::other(format!(
                                "invalid http status code {} - {e}",
                                response.status()
                            )))
                        })?;
                        if !status.is_success() {
                            tracing::warn!(
                                %status,
                                "response code for keep-alive not successful"
                            );
                            return Err(ServiceError::UnhandledResponseCode {
                                status,
                            });
                        }
                    } else {
                        tracing::warn!(
                            ?response,
                            "response for non existing request"
                        );
                    }
                }

                Ok(())
            },
            (Type::Response, _, None) => Err(ServiceError::InvalidFrame {
                reason: "type was response, but does not contain response",
            }),
        }
    }

    fn next_request_id(&self) -> u64 {
        use rand::Rng;
        let mut rng = rand::rng();
        loop {
            let id = rng.random();
            if !self.outgoing_requests.contains_key(&id) {
                return id;
            }
        }
    }

    async fn run(mut self) -> Result<(), ServiceError> {
        // A keepalive sent before the server registers our presence makes it close the socket.
        let mut ka_interval = tokio::time::interval_at(
            Instant::now() + push_service::KEEPALIVE_TIMEOUT_SECONDS,
            push_service::KEEPALIVE_TIMEOUT_SECONDS,
        );
        // By default, ticks missed in a stall come all at once, with no time for an answer in between.
        ka_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Not an `Instant`, which stands still during sleep on Linux and macOS.
        let mut last_tick = SystemTime::now();
        // The answer to a keepalive can wait behind a lot of messages.
        let mut heard_since_tick = false;

        loop {
            // The tick is last: the answer it checks for may still wait to be read.
            futures::select_biased! {
                // Process requests from the application, forward them to Signal
                x = self.requests.next() => {
                    match x {
                        Some((mut request, responder)) => {
                            use prost::Message;

                            // Regenerate ID if already in the table
                            request.id = Some(
                                request
                                    .id
                                    .filter(|x| !self.outgoing_requests.contains_key(x))
                                    .unwrap_or_else(|| self.next_request_id()),
                            );
                            tracing::trace!(?request, "sending WebSocketRequestMessage");

                            self.outgoing_requests.insert(request.id.unwrap(), responder);
                            let msg = WebSocketMessage {
                                r#type: Some(web_socket_message::Type::Request.into()),
                                request: Some(request),
                                ..Default::default()
                            };
                            let buffer = msg.encode_to_vec();
                            self.ws.send(reqwest_websocket::Message::Binary(buffer.into())).await?
                        }
                        None => {
                            debug!("end of application request stream; websocket closing");
                            return Ok(());
                        }
                    }
                }
                // Incoming websocket message
                web_socket_item = self.ws.next().fuse() => {
                    use reqwest_websocket::Message;
                    heard_since_tick = true;
                    match web_socket_item {
                        Some(Ok(Message::Close { code, reason })) => {
                            tracing::warn!(%code, reason, "websocket closed");
                            break;
                        },
                        Some(Ok(Message::Binary(frame))) => {
                            self.process_frame(frame).await?;
                        }
                        Some(Ok(Message::Ping(_))) => {
                            tracing::trace!("received ping");
                        }
                        Some(Ok(Message::Pong(_))) => {
                            tracing::trace!("received pong");
                        }
                        Some(Ok(Message::Text(_))) => {
                            tracing::trace!("received text (unsupported, skipping)");
                        }
                        Some(Err(e)) => return Err(e.into()),
                        None => {
                            return Err(ServiceError::WsClosing {
                                reason: "end of web request stream; socket closing"
                            });
                        }
                    }
                }
                response = self.outgoing_responses.next() => {
                    use prost::Message;
                    match response {
                        Some(Ok(response)) => {
                            tracing::trace!("sending response {:?}", response);

                            let msg = WebSocketMessage {
                                r#type: Some(web_socket_message::Type::Response.into()),
                                response: Some(response),
                                ..Default::default()
                            };
                            let buffer = msg.encode_to_vec();
                            self.ws.send(buffer.into()).await?;
                        }
                        Some(Err(error)) => {
                            // An envelope left unacknowledged (see `AckHandle`), for the server to send again.
                            tracing::debug!(%error, "a request went unanswered; continuing");
                        }
                        None => {
                            unreachable!("outgoing responses should never fuse")
                        }
                    }
                }
                _ = ka_interval.tick().fuse() => {
                    use prost::Message;
                    let since_last_tick = last_tick.elapsed().unwrap_or_default();
                    last_tick = SystemTime::now();
                    let heard = mem::take(&mut heard_since_tick);
                    let unanswered = !heard && !self.outgoing_keep_alive_set.is_empty();
                    if since_last_tick > CLOSED_BY_SERVER_AFTER || unanswered {
                        tracing::warn!(?since_last_tick, "Websocket will be closed due to failed keepalives.");
                        if let Err(e) = self.ws.close(reqwest_websocket::CloseCode::Away, None).await {
                            tracing::debug!("Could not close WebSocket: {:?}", e);
                        }
                        self.outgoing_keep_alive_set.clear();
                        break;
                    }
                    tracing::debug!("sending keep-alive");
                    let request = WebSocketRequestMessage::new(Method::GET)
                        .id(self.next_request_id())
                        .path(&self.keep_alive_path)
                        .build();
                    self.outgoing_keep_alive_set.insert(request.id.unwrap());
                    let msg = WebSocketMessage {
                        r#type: Some(web_socket_message::Type::Request.into()),
                        request: Some(request),
                        ..Default::default()
                    };
                    let buffer = msg.encode_to_vec();
                    if let Err(e) = self.ws.send(reqwest_websocket::Message::Binary(buffer.into())).await {
                        tracing::info!("Websocket sink has closed: {:?}.", e);
                        break;
                    };
                },
            }
        }
        Ok(())
    }
}

impl<C: WebSocketType> SignalWebSocket<C> {
    fn inner_locked(&self) -> MutexGuard<'_, SignalWebSocketInner> {
        self.inner.lock().unwrap()
    }

    pub fn new(
        ws: WebSocket,
        grpc: GrpcChannels,
        keep_alive_path: String,
        servers: SignalServers,
    ) -> (Self, impl Future<Output = ()>) {
        // Create process
        let (incoming_request_sink, incoming_request_stream) =
            mpsc::unbounded();
        let (outgoing_request_sink, outgoing_requests) = mpsc::channel(1);

        let process = SignalWebSocketProcess {
            keep_alive_path,
            requests: outgoing_requests,
            request_sink: incoming_request_sink,
            outgoing_requests: HashMap::default(),
            outgoing_keep_alive_set: HashSet::new(),
            // Initializing the FuturesUnordered with a `pending` future means it will never fuse
            // itself, so an "empty" FuturesUnordered will still allow new futures to be added.
            outgoing_responses: vec![
                Box::pin(futures::future::pending()) as BoxFuture<_>
            ]
            .into_iter()
            .collect(),
            ws,
        };
        let process = process.run().map(|x| match x {
            Ok(()) => (),
            Err(e) => {
                tracing::error!("SignalWebSocket: {}", e);
            },
        });

        (
            Self {
                _type: PhantomData,
                request_sink: outgoing_request_sink,
                servers,
                grpc,
                inner: Arc::new(Mutex::new(SignalWebSocketInner {
                    stream: Some(SignalRequestStream {
                        inner: incoming_request_stream,
                    }),
                })),
            },
            process,
        )
    }

    pub fn servers(&self) -> SignalServers {
        self.servers
    }

    pub fn is_closed(&self) -> bool {
        self.request_sink.is_closed()
    }

    pub fn is_used(&self) -> bool {
        self.inner_locked().stream.is_none()
    }

    pub(crate) fn take_request_stream(
        &mut self,
    ) -> Option<SignalRequestStream> {
        self.inner_locked().stream.take()
    }

    pub(crate) fn return_request_stream(&mut self, r: SignalRequestStream) {
        self.inner_locked().stream.replace(r);
    }

    // XXX Ideally, this should take an *async* closure, then we could get rid of the
    // `take_request_stream` and `return_request_stream`.
    pub async fn with_request_stream<
        R: 'static,
        F: FnOnce(&mut SignalRequestStream) -> R,
    >(
        &mut self,
        f: F,
    ) -> R {
        let mut s = self
            .inner_locked()
            .stream
            .take()
            .expect("request stream invariant");
        let r = f(&mut s);
        self.inner_locked().stream.replace(s);
        r
    }

    pub fn request(
        &mut self,
        r: WebSocketRequestMessage,
    ) -> impl Future<Output = Result<WebSocketResponseMessage, ServiceError>>
    {
        let (sink, recv): (
            oneshot::Sender<Result<WebSocketResponseMessage, ServiceError>>,
            _,
        ) = oneshot::channel();

        let mut request_sink = self.request_sink.clone();
        async move {
            if let Err(_e) = request_sink.send((r, sink)).await {
                return Err(ServiceError::WsClosing {
                    reason: "WebSocket closing while sending request",
                });
            }
            // Handle the oneshot sender error for dropped senders.
            match recv.await {
                Ok(x) => x,
                Err(_) => Err(ServiceError::WsClosing {
                    reason: "WebSocket closing while waiting for a response",
                }),
            }
        }
    }
}

impl fmt::Debug for WebSocketRequestMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketRequestMessage")
            .field("id", &self.id)
            .field("verb", &self.verb)
            .field("path", &self.path)
            .field("body_size", &self.body().len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for WebSocketResponseMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketResponseMessage")
            .field("id", &self.id)
            .field("status", &self.status)
            .field("body_size", &self.body().len())
            .finish_non_exhaustive()
    }
}

impl WebSocketResponseMessage {
    pub async fn json<T: for<'a> serde::Deserialize<'a>>(
        &self,
    ) -> Result<T, ServiceError> {
        self.body
            .as_ref()
            .ok_or(ServiceError::UnsupportedContent)
            .and_then(|b| serde_json::from_slice(b).map_err(Into::into))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::assert_matches;

    use async_tungstenite::{
        tokio::{accept_async, TokioAdapter},
        tungstenite, WebSocketStream,
    };
    use prost::Message;
    use reqwest_websocket::Upgrade;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    pub(crate) type ServerSocket = WebSocketStream<TokioAdapter<TcpStream>>;

    pub(crate) async fn connect(
    ) -> (SignalWebSocket<Unidentified>, ServerSocket) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let grpc =
            GrpcChannels::new(&SignalServers::Staging.into(), None, "test")
                .unwrap();
        connect_with(grpc).await
    }

    pub(crate) async fn connect_with<C: WebSocketType>(
        grpc: GrpcChannels,
    ) -> (SignalWebSocket<C>, ServerSocket) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let accept = async {
            let (stream, _) = listener.accept().await.unwrap();
            accept_async(stream).await.unwrap()
        };
        let open = async {
            let request = reqwest::Client::new().get(url).upgrade();
            let response = request.send().await.unwrap();
            response.into_websocket().await.unwrap()
        };
        let (server, ws) = tokio::join!(accept, open);

        let (ws, process) = SignalWebSocket::new(
            ws,
            grpc,
            "/v1/keepalive".to_owned(),
            SignalServers::Staging,
        );
        tokio::spawn(process);
        tokio::task::yield_now().await;
        (ws, server)
    }

    /// No task runs for this long, while the network goes on.
    async fn stall(duration: Duration) {
        std::thread::sleep(Duration::from_millis(20));
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
    }

    async fn next_request(server: &mut ServerSocket) -> u64 {
        let message = server.next().await.unwrap().unwrap();
        let tungstenite::Message::Binary(frame) = message else {
            panic!("expected a request, got {message:?}");
        };
        let request = WebSocketMessage::decode(frame).unwrap().request;
        request.unwrap().id.unwrap()
    }

    async fn answer(server: &mut ServerSocket, id: u64) {
        let message = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Response.into()),
            response: Some(WebSocketResponseMessage {
                id: Some(id),
                status: Some(200),
                ..Default::default()
            }),
            ..Default::default()
        };
        let frame = message.encode_to_vec().into();
        server
            .send(tungstenite::Message::Binary(frame))
            .await
            .unwrap();
    }

    #[test]
    fn a_request_and_a_response_are_logged_without_what_is_in_them() {
        let body = Some(vec![211; 3]);
        let headers = vec!["secret: secret".to_owned()];
        let request = WebSocketRequestMessage {
            path: Some("/v1/address".to_owned()),
            body: body.clone(),
            headers: headers.clone(),
            ..Default::default()
        };
        let response = WebSocketResponseMessage {
            status: Some(500),
            message: Some("secret".to_owned()),
            body,
            headers,
            ..Default::default()
        };
        let logged = format!("{request:?} {response:?}");
        assert!(!logged.contains("211") && !logged.contains("secret"));
        assert!(logged.contains("/v1/address") && logged.contains("500"));
    }

    #[tokio::test]
    async fn a_healthy_socket_stays_open_after_long_stalls() {
        let (_ws, mut server) = connect().await;
        for _ in 0..3 {
            stall(3 * push_service::KEEPALIVE_TIMEOUT_SECONDS).await;
            let keep_alive = next_request(&mut server).await;
            answer(&mut server, keep_alive).await;
        }
    }

    #[tokio::test]
    async fn an_answer_that_waits_to_be_read_counts() {
        let (_ws, mut server) = connect().await;
        // Often enough that no lucky order of events passes.
        for _ in 0..20 {
            stall(push_service::KEEPALIVE_TIMEOUT_SECONDS).await;
            let keep_alive = next_request(&mut server).await;
            answer(&mut server, keep_alive).await;
        }
    }

    #[tokio::test]
    async fn a_busy_socket_stays_open_while_an_answer_is_on_its_way() {
        let (ws, mut server) = connect().await;
        for _ in 0..3 {
            stall(push_service::KEEPALIVE_TIMEOUT_SECONDS).await;
            next_request(&mut server).await;
            server
                .send(tungstenite::Message::Text("busy".into()))
                .await
                .unwrap();
        }
        assert!(!ws.is_closed());
    }

    #[tokio::test]
    async fn requests_fail_once_the_server_is_gone() {
        let (mut ws, mut server) = connect().await;
        let request = WebSocketRequestMessage::new(Method::GET).build();
        let response = tokio::spawn(ws.request(request));
        next_request(&mut server).await;

        stall(push_service::KEEPALIVE_TIMEOUT_SECONDS).await;
        next_request(&mut server).await;
        stall(push_service::KEEPALIVE_TIMEOUT_SECONDS).await;

        let error = response.await.unwrap().unwrap_err();
        assert_matches!(error, ServiceError::WsClosing { .. });
        assert!(ws.is_closed());
    }
}
