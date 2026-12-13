//! WebSocket: the client's upgrade request goes to Odoo's gevent port; once Odoo answers
//! `101 Switching Protocols`, both sides are joined into a raw byte tunnel (no frame decoding).

use std::net::IpAddr;
use std::sync::Arc;

use http::{Request, Response, header};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tracing::debug;

use super::Proxy;
use crate::body::{self, Body};
use crate::listener::ConnInfo;

/// An HTTP/1.1 `Connection: upgrade` + `Upgrade: websocket` request.
/// (HTTP/2 websockets, RFC 8441, aren't offered, so browsers use HTTP/1.1 for them.)
pub fn is_upgrade_request<B>(req: &Request<B>) -> bool {
    let has_token = |name, token: &str| {
        req.headers().get_all(name).iter().any(|v| {
            v.to_str()
                .is_ok_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
        })
    };
    req.version() == http::Version::HTTP_11
        && has_token(header::CONNECTION, "upgrade")
        && has_token(header::UPGRADE, "websocket")
}

/// Answers the client with Odoo's `101` (headers intact) and spawns the tunnel. The tunnel
/// is tracked, and closed when shutdown starts.
pub fn tunnel(
    proxy: &Proxy,
    mut upstream_resp: Response<Incoming>,
    client: OnUpgrade,
    site: Arc<str>,
    client_ip: IpAddr,
    conn: Arc<ConnInfo>,
    open: crate::metrics::WebsocketGuard,
) -> Response<Body> {
    let upstream = hyper::upgrade::on(&mut upstream_resp);
    let shutdown = proxy.shutdown.clone();
    proxy.tasks.spawn(async move {
        // Holds the connection's place in the per-address connection count while open, and
        // counts the tunnel in `janus_websockets_open`.
        let _conn = conn;
        let _open = open;
        let (client, upstream) = match tokio::try_join!(client, upstream) {
            Ok(pair) => pair,
            Err(e) => {
                debug!(%site, client = %client_ip, error = %e, "websocket upgrade failed");
                return;
            }
        };
        let (mut client, mut upstream) = (TokioIo::new(client), TokioIo::new(upstream));
        tokio::select! {
            r = tokio::io::copy_bidirectional(&mut client, &mut upstream) => match r {
                Ok((up, down)) => debug!(%site, client = %client_ip, up, down, "websocket closed"),
                Err(e) => debug!(%site, client = %client_ip, error = %e, "websocket closed with error"),
            },
            // The Odoo web client reconnects on its own after a restart.
            () = shutdown.cancelled() => debug!(%site, client = %client_ip, "websocket closed for shutdown"),
        }
    });
    let (parts, _) = upstream_resp.into_parts();
    Response::from_parts(parts, body::empty())
}
