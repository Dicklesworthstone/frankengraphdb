//! Production native FGP client over the dedicated HTTP/2 byte-stream profile.
//!
//! HTTP status is carrier admission only. The ordinary FGP state machine still
//! negotiates, authenticates and selects a database; writes are never replayed.

use super::{Client, ClientError, establish, valid_authority};
use crate::http2::Http2Io;
use crate::transport::DuplexIo;
use asupersync::Cx;
use asupersync::net::TcpStream;
use std::net::SocketAddr;

/// HTTP authority for the native FGP endpoint at /v1/fgp.
///
/// The address to dial and the verified TLS identity are independent inputs.
/// An authority has a DNS name, IPv4 address or bracketed IPv6 address and an
/// optional numeric port. It contains no userinfo, path, query or credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http2Target {
    authority: String,
}

impl Http2Target {
    /// Validate the authority before opening a socket or reading a credential.
    pub fn new(authority: String) -> Result<Self, ClientError> {
        if !valid_authority(&authority) {
            return Err(ClientError::Protocol("invalid HTTP/2 authority"));
        }
        Ok(Self { authority })
    }

    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }
}

impl Client {
    /// Connect using cleartext HTTP/2 prior knowledge, then authenticate FGP.
    ///
    /// One thirty-second context-clock deadline covers TCP connection, HTTP/2
    /// admission and FGP authentication. No upgrade, redirect or retry occurs.
    pub async fn connect_http2(
        cx: &Cx,
        target: &Http2Target,
        addr: SocketAddr,
        credential: Vec<u8>,
    ) -> Result<Self, ClientError> {
        establish(cx, async {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|error| ClientError::Io(error.kind()))?;
            let _ = stream.set_nodelay(true);
            connect_admitted(cx, target, stream, credential, false).await
        })
        .await
    }

    /// Admit an established HTTP/2 transport, then authenticate native FGP.
    ///
    /// The secure flag describes the actual stream and chooses https or http
    /// for :scheme. A secure caller must already have verified the TLS identity
    /// and required h2 ALPN. No FGP HELLO or credential is emitted until the
    /// complete response passes the exact HTTP 200/application/fgp profile.
    /// The thirty-second deadline spans HTTP/2 admission through AUTH_OK.
    pub async fn connect_http2_stream(
        cx: &Cx,
        target: &Http2Target,
        stream: impl DuplexIo + 'static,
        credential: Vec<u8>,
        secure: bool,
    ) -> Result<Self, ClientError> {
        establish(cx, connect_admitted(cx, target, stream, credential, secure)).await
    }
}

async fn connect_admitted(
    cx: &Cx,
    target: &Http2Target,
    stream: impl DuplexIo + 'static,
    credential: Vec<u8>,
    secure: bool,
) -> Result<Client, ClientError> {
    let stream = Http2Io::client(cx, stream, target.authority(), secure)
        .await
        .map_err(|error| ClientError::Io(error.kind()))?;
    Client::connect_stream(cx, stream, credential).await
}

#[cfg(test)]
mod tests;
