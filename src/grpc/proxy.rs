use std::{
    net::SocketAddr,
    task::{Context, Poll},
    time::Duration,
};

use hyper_util::{
    client::{
        legacy::connect::{
            proxy::{SocksV4, SocksV5, Tunnel},
            HttpConnector,
        },
        proxy::matcher::Intercept,
    },
    rt::TokioIo,
};
use tokio::{
    net::{lookup_host, TcpStream},
    time::timeout,
};
use tonic::codegen::{http::Uri, BoxFuture, Service, StdError};

/// Each for TCP, with what the proxy needs, and for TLS.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects to a server, through a proxy if there is one. TLS comes on top.
#[derive(Clone)]
pub(super) struct ProxyConnector {
    http: HttpConnector,
    proxy: Option<Intercept>,
}

impl ProxyConnector {
    pub(super) fn new(proxy: Option<Intercept>) -> Self {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        // Shared between the addresses of a name, so one can fail.
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));
        Self { http, proxy }
    }
}

impl Service<Uri> for ProxyConnector {
    type Response = TokioIo<TcpStream>;
    type Error = StdError;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, server: Uri) -> Self::Future {
        let connecting = connect(self.proxy.clone(), self.http.clone(), server);
        Box::pin(async { timeout(CONNECT_TIMEOUT, connecting).await? })
    }
}

async fn connect(
    proxy: Option<Intercept>,
    mut http: HttpConnector,
    server: Uri,
) -> Result<TokioIo<TcpStream>, StdError> {
    let Some(proxy) = proxy else {
        return Ok(http.call(server).await?);
    };
    let address = proxy.uri().clone();
    match address.scheme_str() {
        Some("socks5" | "socks5h") => {
            let mut socks = SocksV5::new(address, http);
            if let Some((user, password)) = proxy.raw_auth() {
                socks = socks.with_auth(user.to_owned(), password.to_owned());
            }
            Ok(socks.call(server).await?)
        },
        Some("socks4") => {
            let server = with_ipv4(&server).await?;
            Ok(SocksV4::new(address, http).call(server).await?)
        },
        Some("socks4a") => Ok(SocksV4::new(address, http).call(server).await?),
        _ => {
            // Fails for a proxy that wants TLS itself, rather than leaving it out.
            http.enforce_http(true);
            let mut tunnel = Tunnel::new(address, http);
            if let Some(login) = proxy.basic_auth() {
                tunnel = tunnel.with_auth(login.clone());
            }
            Ok(tunnel.call(server).await?)
        },
    }
}

/// SOCKS4 takes no names, and `SocksV4` would hold up the thread to look one up.
async fn with_ipv4(server: &Uri) -> Result<Uri, StdError> {
    let host = server.host().ok_or("the server has no name")?;
    let is_https = server.scheme_str() == Some("https");
    let port = server.port_u16().unwrap_or(if is_https { 443 } else { 80 });
    let address = lookup_host((host, port))
        .await?
        .find(SocketAddr::is_ipv4)
        .ok_or("the server has no IPv4 address")?;
    Ok(format!("http://{address}").parse()?)
}
