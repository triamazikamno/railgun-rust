use super::error::DnsResolveError;
use crate::http_body::read_limited_body;
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::rdata::TXT;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use reqwest::Client;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const DNS_MESSAGE_CONTENT_TYPE: &str = "application/dns-message";
const DOH_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
// RFC 8484 caps DNS messages at 65535 bytes.
const DOH_MAX_RESPONSE_BYTES: usize = 65_535;

#[derive(Clone)]
pub(super) struct TxtResolver {
    doh_endpoints: Vec<String>,
    http: Client,
    // Per request, not client-wide: in Tor/proxy modes `http` is the wallet's shared client.
    doh_request_timeout: Duration,
    system: Option<hickory_resolver::TokioResolver>,
    cache: Arc<Mutex<HashMap<String, Vec<String>>>>,
}

impl TxtResolver {
    pub(super) fn new_with_endpoints(
        doh_endpoints: Vec<String>,
        http: Option<Client>,
        allow_system_dns: bool,
    ) -> Result<Self, DnsResolveError> {
        if doh_endpoints.is_empty() {
            return Err(DnsResolveError::NoDohEndpoints);
        }

        let http = match http {
            Some(http) => http,
            None => Client::builder()
                .user_agent("waku-rust")
                .referer(false)
                .build()
                .map_err(DnsResolveError::HttpClient)?,
        };

        let system = if allow_system_dns {
            Some(hickory_resolver::TokioResolver::builder_tokio()?.build())
        } else {
            None
        };

        Ok(Self {
            doh_endpoints,
            http,
            doh_request_timeout: DOH_REQUEST_TIMEOUT,
            system,
            cache: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub(super) async fn resolve_txt(&self, domain: &str) -> Result<Vec<String>, DnsResolveError> {
        if let Some(cached) = self.cache.lock().await.get(domain).cloned() {
            return Ok(cached);
        }

        let res = match self.resolve_txt_doh(domain).await {
            Ok(v) if !v.is_empty() => v,
            Ok(_) | Err(_) if self.system.is_some() => self.resolve_txt_system(domain).await?,
            Ok(v) => v,
            Err(error) => return Err(error),
        };

        self.cache
            .lock()
            .await
            .insert(domain.to_string(), res.clone());

        Ok(res)
    }

    async fn resolve_txt_system(&self, domain: &str) -> Result<Vec<String>, DnsResolveError> {
        let Some(system) = self.system.as_ref() else {
            return Ok(Vec::new());
        };
        let response =
            system
                .txt_lookup(domain)
                .await
                .map_err(|source| DnsResolveError::SystemLookup {
                    domain: domain.to_string(),
                    source,
                })?;

        Ok(response.iter().map(txt_to_string).collect())
    }

    async fn resolve_txt_doh(&self, domain: &str) -> Result<Vec<String>, DnsResolveError> {
        let request = build_txt_query(domain)?;
        let mut last_error = None;

        for endpoint in &self.doh_endpoints {
            match self
                .resolve_txt_doh_endpoint(endpoint, request.clone())
                .await
            {
                Ok(records) => return Ok(records),
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error.unwrap_or(DnsResolveError::NoDohEndpoints))
    }

    async fn resolve_txt_doh_endpoint(
        &self,
        endpoint: &str,
        request: Vec<u8>,
    ) -> Result<Vec<String>, DnsResolveError> {
        let resp = self
            .http
            .post(endpoint)
            .header(reqwest::header::CONTENT_TYPE, DNS_MESSAGE_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, DNS_MESSAGE_CONTENT_TYPE)
            .body(request)
            .timeout(self.doh_request_timeout)
            .send()
            .await
            .map_err(DnsResolveError::DohRequest)?;

        let status = resp.status();
        if !status.is_success() {
            return Err(DnsResolveError::DohStatus(status));
        }

        let body = read_limited_body(resp, DOH_MAX_RESPONSE_BYTES)
            .await
            .map_err(DnsResolveError::DohBody)?;
        let parsed = Message::from_vec(&body).map_err(DnsResolveError::DohParse)?;
        if parsed.response_code() != ResponseCode::NoError {
            return Err(DnsResolveError::DohResponseCode(parsed.response_code()));
        }

        Ok(parsed
            .answers()
            .iter()
            .filter_map(|record| match record.data() {
                RData::TXT(txt) => Some(txt_to_string(txt)),
                _ => None,
            })
            .collect())
    }
}

fn build_txt_query(domain: &str) -> Result<Vec<u8>, DnsResolveError> {
    let mut name = Name::from_ascii(domain).map_err(DnsResolveError::DohEncode)?;
    name.set_fqdn(true);
    let mut message = Message::new();
    message
        .set_recursion_desired(true)
        .add_query(Query::query(name, RecordType::TXT));
    message.to_vec().map_err(DnsResolveError::DohEncode)
}

fn txt_to_string(txt: &TXT) -> String {
    let mut value = String::new();
    for part in txt.txt_data() {
        value.push_str(&String::from_utf8_lossy(part));
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig};
    use hickory_resolver::name_server::TokioConnectionProvider;
    use hickory_resolver::proto::op::MessageType;
    use hickory_resolver::proto::rr::Record;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn spawn_doh_response(status_line: &'static str, body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock DoH server");
        let addr = listener.local_addr().expect("mock DoH addr");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let header = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: {DNS_MESSAGE_CONTENT_TYPE}\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                stream
                    .write_all(header.as_bytes())
                    .expect("write mock DoH response header");
                stream
                    .write_all(&body)
                    .expect("write mock DoH response body");
            }
        });
        format!("http://{addr}/dns-query")
    }

    fn txt_response_body(domain: &str, txt_chunks: Vec<String>) -> Vec<u8> {
        let mut name = Name::from_ascii(domain).expect("test DNS name");
        name.set_fqdn(true);
        let mut message = Message::new();
        message
            .set_message_type(MessageType::Response)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .add_query(Query::query(name.clone(), RecordType::TXT))
            .add_answer(Record::from_rdata(
                name,
                60,
                RData::TXT(TXT::new(txt_chunks)),
            ));
        message.to_vec().expect("encode mock DoH response")
    }

    #[test]
    fn no_system_dns_skips_system_resolver_initialization() {
        let resolver = TxtResolver::new_with_endpoints(
            vec!["http://127.0.0.1:9/dns-query".to_string()],
            None,
            false,
        )
        .expect("resolver");
        assert!(resolver.system.is_none());
    }

    #[tokio::test]
    async fn doh_wireformat_txt_response_is_parsed() {
        let endpoint = spawn_doh_response(
            "200 OK",
            txt_response_body(
                "example.invalid",
                vec!["part1".to_string(), "part2".to_string()],
            ),
        );
        let resolver =
            TxtResolver::new_with_endpoints(vec![endpoint], None, false).expect("resolver");
        let records = resolver
            .resolve_txt("example.invalid")
            .await
            .expect("DoH TXT lookup");
        assert_eq!(records, vec!["part1part2"]);
    }

    #[tokio::test]
    async fn no_system_dns_reports_doh_failure() {
        let endpoint = spawn_doh_response("503 Service Unavailable", Vec::new());
        let resolver =
            TxtResolver::new_with_endpoints(vec![endpoint], None, false).expect("resolver");
        let err = resolver
            .resolve_txt("example.invalid")
            .await
            .expect_err("DoH failure should not fall back to system DNS");
        assert!(matches!(err, DnsResolveError::DohStatus(_)));
    }

    #[tokio::test]
    async fn doh_fallback_is_tried_immediately() {
        let failing_endpoint = spawn_doh_response("503 Service Unavailable", Vec::new());
        let fallback_endpoint = spawn_doh_response(
            "200 OK",
            txt_response_body("example.invalid", vec!["fallback".to_string()]),
        );
        let resolver =
            TxtResolver::new_with_endpoints(vec![failing_endpoint, fallback_endpoint], None, false)
                .expect("resolver");

        let records = resolver
            .resolve_txt("example.invalid")
            .await
            .expect("fallback DoH TXT lookup");

        assert_eq!(records, vec!["fallback"]);
    }

    #[tokio::test]
    async fn stalled_doh_body_times_out_and_falls_back() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stalled DoH server");
        let stalled_endpoint = format!(
            "http://{}/dns-query",
            listener.local_addr().expect("stalled DoH addr")
        );
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let header = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: {DNS_MESSAGE_CONTENT_TYPE}\r\ncontent-length: 512\r\n\r\n"
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = release_rx.recv();
            }
        });
        let fallback_endpoint = spawn_doh_response(
            "200 OK",
            txt_response_body("example.invalid", vec!["fallback".to_string()]),
        );
        let mut resolver =
            TxtResolver::new_with_endpoints(vec![stalled_endpoint, fallback_endpoint], None, false)
                .expect("resolver");
        resolver.doh_request_timeout = Duration::from_millis(200);

        let records = tokio::time::timeout(
            Duration::from_secs(5),
            resolver.resolve_txt("example.invalid"),
        )
        .await
        .expect("stalled DoH body must not block fallback")
        .expect("fallback DoH TXT lookup");
        drop(release_tx);

        assert_eq!(records, vec!["fallback"]);
    }

    #[tokio::test]
    async fn system_txt_record_strings_are_joined() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind mock DNS server");
        let dns_addr = socket.local_addr().expect("mock DNS addr");
        std::thread::spawn(move || {
            let mut buf = [0_u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf) {
                let query = Message::from_vec(&buf[..len]).expect("parse mock DNS query");
                let mut response = Message::from_vec(&txt_response_body(
                    "example.com",
                    vec!["part1".to_string(), "part2".to_string()],
                ))
                .expect("parse mock DNS response");
                response.set_id(query.id());
                let bytes = response.to_vec().expect("encode mock DNS response");
                let _ = socket.send_to(&bytes, peer);
            }
        });
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            NameServerConfigGroup::from_ips_clear(&[dns_addr.ip()], dns_addr.port(), true),
        );
        let endpoint = spawn_doh_response("503 Service Unavailable", Vec::new());
        let mut resolver =
            TxtResolver::new_with_endpoints(vec![endpoint], None, false).expect("resolver");
        resolver.system = Some(
            hickory_resolver::TokioResolver::builder_with_config(
                config,
                TokioConnectionProvider::default(),
            )
            .build(),
        );

        let records = resolver
            .resolve_txt("example.com")
            .await
            .expect("system TXT lookup");

        assert_eq!(records, vec!["part1part2"]);
    }
}
