//! Authenticated Spectrum ingress. The signed body is a single line of
//! metadata followed by one DNS wire message without a TCP length prefix.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use sha2::Sha256;

use crate::clock::unix_secs;
use crate::dns::{DnsHandler, Transport};
use crate::http::Resp;

pub struct Bridge {
    dns: Arc<DnsHandler>,
    key: Hmac<Sha256>,
}

impl Bridge {
    pub fn new(dns: Arc<DnsHandler>, key: &str) -> Self {
        Self { dns, key: Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC key") }
    }

    pub async fn serve<B>(&self, req: Request<B>) -> Resp
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let reject = |status| Response::builder().status(status).body(Full::new(Bytes::new())).unwrap();
        if req.method() != Method::POST {
            return reject(StatusCode::METHOD_NOT_ALLOWED);
        }
        let mut signature = [0; 32];
        let Some(sig) = req.headers().get("x-dns-signature") else {
            return reject(StatusCode::UNAUTHORIZED);
        };
        if hex::decode_to_slice(sig.as_bytes(), &mut signature).is_err() {
            return reject(StatusCode::UNAUTHORIZED);
        }
        let read = Limited::new(req.into_body(), 65535 + 96).collect();
        let Ok(Ok(body)) = tokio::time::timeout(Duration::from_secs(3), read).await else {
            return reject(StatusCode::BAD_REQUEST);
        };
        let bytes = body.to_bytes();
        let mut mac = self.key.clone();
        mac.update(&bytes);
        if mac.verify_slice(&signature).is_err() {
            return reject(StatusCode::UNAUTHORIZED);
        }
        let Some(end) = bytes.iter().take(96).position(|&b| b == b'\n') else {
            return reject(StatusCode::BAD_REQUEST);
        };
        let line = std::str::from_utf8(&bytes[..end]).unwrap_or_default();
        let mut fields = line.splitn(3, ' ');
        let Some(stamp) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
            return reject(StatusCode::BAD_REQUEST);
        };
        if stamp.abs_diff(unix_secs(SystemTime::now())) > 30 {
            return reject(StatusCode::UNAUTHORIZED);
        }
        let packet = &bytes[end + 1..];
        let transport = match fields.next() {
            Some("udp") if packet.len() <= 4096 => Transport::Udp,
            Some("tcp") if packet.len() <= 65535 => Transport::Tcp,
            _ => return reject(StatusCode::BAD_REQUEST),
        };
        let Some(peer) = fields.next().and_then(|v| v.parse::<SocketAddr>().ok()) else {
            return reject(StatusCode::BAD_REQUEST);
        };
        let Some(reply) = self.dns.respond(packet, peer.ip().to_canonical(), transport).await else {
            return reject(StatusCode::NO_CONTENT);
        };
        Response::builder()
            .header(header::CONTENT_TYPE, "application/dns-message")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::from(reply)))
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::test_config;
    use crate::store::{MemStore, Store};
    use crate::token;
    use hickory_proto::op::{Edns, Message, Query};
    use hickory_proto::rr::{Name, RecordType, rdata::opt::EdnsOption};

    fn request(b: &Bridge, packet: &[u8], metadata: &str) -> Request<Full<Bytes>> {
        let bytes = [metadata.as_bytes(), b"\n", packet].concat();
        let mut mac = b.key.clone();
        mac.update(&bytes);
        Request::post("/dns-query")
            .header("x-dns-signature", hex::encode(mac.finalize().into_bytes()))
            .body(Full::new(Bytes::from(bytes)))
            .unwrap()
    }

    #[tokio::test]
    async fn verifies_metadata_and_preserves_ecs() {
        let cfg = Arc::new(test_config());
        let store = Arc::new(Store::Memory(MemStore::default()));
        let b = Bridge::new(Arc::new(DnsHandler::new(cfg.clone(), store.clone())), "test key");
        let now = SystemTime::now();
        let t = unix_secs(now);
        for (transport, addr, ip) in
            [("tcp", "[2001:db8::1]:3333", "2001:db8::1"), ("udp", "192.0.2.10:3322", "192.0.2.10")]
        {
            let token = token::mint(&cfg, now);
            let mut query = Message::query();
            query.add_query(Query::query(Name::from_ascii(format!("{token}.example.test.")).unwrap(), RecordType::A));
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::Subnet("203.0.113.0/24".parse().unwrap()));
            query.set_edns(edns);
            let raw = query.to_vec().unwrap();
            let make = |stamp| request(&b, &raw, &format!("{stamp} {transport} {addr}"));
            let mut bad = make(t);
            *bad.body_mut() = Full::new(Bytes::from_static(b"changed"));
            assert_eq!(b.serve(bad).await.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(b.serve(make(t - 31)).await.status(), StatusCode::UNAUTHORIZED);
            assert!(store.get(&token).await.is_none());
            let resp = b.serve(make(t)).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let reply = Message::from_vec(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
            assert!(reply.metadata.authoritative);
            let capture = store.get(&token).await.unwrap();
            assert_eq!(capture.resolver_ip, ip);
            assert_eq!(capture.ecs, "203.0.113.0/24");
        }
    }
}
