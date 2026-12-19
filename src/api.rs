//! The backend calls (docs/backend-wire.md): enrollment, config refresh and the status heartbeat. Nothing the
//! backend answers is ever run: the config is data, checked by `config`, and the heartbeat's answer is discarded.

use std::fmt;
use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::config::{ConfigError, TunnelConfig};

pub const API_BASE: &str = "https://api.clouduxe.com";
pub const SCHEMA: &str = "1";
const MAX_BODY: u64 = 64 * 1024;
const MAX_STATUS_BODY: u64 = 4 * 1024;

#[derive(Debug)]
pub enum ApiError {
    /// The token, or this server's client token, is not (or no longer) valid: 401, 404 or 410.
    Refused(u16),
    /// A schema 1 answer without the app's fields: a backend that predates Mirage Connect.
    Unsupported,
    /// 429: slow down, for the Retry-After the backend gave (if any). Never a failure.
    RateLimited(Option<Duration>),
    Status(u16),
    Invalid(String),
    Transport(String),
}

/// A Retry-After value in seconds (1 s to 1 h). The HTTP-date form, or anything else, is None: the caller then
/// doubles its own interval.
pub fn parse_retry_after(v: &str) -> Option<Duration> {
    let v = v.trim();
    if v.is_empty() || v.len() > 6 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let s: u64 = v.parse().ok()?;
    Some(Duration::from_secs(s.clamp(1, 3600)))
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Refused(c) => write!(f, "Mirage refused this server's token (HTTP {c})"),
            ApiError::Unsupported => f.write_str("This Mirage service does not support the Mirage Connect app yet"),
            ApiError::RateLimited(_) => f.write_str("Mirage asked this server to slow down (HTTP 429)"),
            ApiError::Status(c) => write!(f, "Mirage answered HTTP {c}"),
            ApiError::Invalid(m) => write!(f, "Mirage sent an answer this app cannot use: {m}"),
            ApiError::Transport(m) => write!(f, "could not reach Mirage: {m}"),
        }
    }
}

impl std::error::Error for ApiError {}

impl From<ConfigError> for ApiError {
    fn from(e: ConfigError) -> Self {
        ApiError::Invalid(e.0)
    }
}

/// The panel's single-use enrollment token, or the client token the backend issues: 32 bytes, base64url.
pub fn valid_token(t: &str) -> bool {
    t.len() == 43 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug)]
pub struct Enrolled {
    pub client_token: String,
    pub config: TunnelConfig,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Heartbeat {
    pub version: &'static str,
    pub os: &'static str,
    pub data_plane: &'static str,
    pub state: &'static str,
    pub handshake_age_s: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub lock: bool,
    pub key_gen: u32,
    pub error: Option<&'static str>,
}

/// Parses the enrollment answer: `{ keyGen, clientToken, tunnel }`.
pub fn parse_enrolled(body: &[u8]) -> Result<Enrolled, ApiError> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| ApiError::Invalid("not JSON".into()))?;
    let obj = v.as_object().ok_or_else(|| ApiError::Invalid("not an object".into()))?;
    let (Some(token), Some(tunnel)) = (obj.get("clientToken"), obj.get("tunnel")) else {
        return Err(ApiError::Unsupported);
    };
    if obj.keys().any(|k| !matches!(k.as_str(), "keyGen" | "clientToken" | "tunnel")) {
        return Err(ApiError::Invalid("unknown field".into()));
    }
    let token = token.as_str().filter(|t| valid_token(t)).ok_or_else(|| ApiError::Invalid("clientToken".into()))?;
    let wire = serde_json::from_value(tunnel.clone()).map_err(|e| ApiError::Invalid(format!("tunnel ({e})")))?;
    let config = TunnelConfig::from_wire(wire)?;
    if let Some(kg) = obj.get("keyGen") {
        if kg.as_u64() != Some(u64::from(config.key_gen)) {
            return Err(ApiError::Invalid("keyGen differs from the tunnel's".into()));
        }
    }
    Ok(Enrolled { client_token: token.to_owned(), config })
}

pub struct Client {
    agent: ureq::Agent,
    base: String,
    user_agent: String,
}

/// TLS through ring. (rustls marks ring's provider deprecated only because it lacks post-quantum key exchange;
/// these calls carry a short-lived token and public data.)
#[allow(deprecated)]
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl Client {
    pub fn new() -> Self {
        Self::with_base(base_url())
    }

    pub fn with_base(base: String) -> Self {
        let https = base.starts_with("https://");
        let tls = ureq::tls::TlsConfig::builder().unversioned_rustls_crypto_provider(tls_provider()).build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(https)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(20)))
            .tls_config(tls)
            .build()
            .into();
        let user_agent = format!("mirage-connect/{} ({})", env!("CARGO_PKG_VERSION"), std::env::consts::OS);
        Self { agent, base, user_agent }
    }

    fn read(resp: ureq::http::Response<ureq::Body>, limit: u64) -> Result<(u16, Vec<u8>), ApiError> {
        let code = resp.status().as_u16();
        let mut body = Vec::new();
        let mut reader = resp.into_body().into_reader().take(limit + 1);
        reader.read_to_end(&mut body).map_err(|e| ApiError::Transport(e.to_string()))?;
        if body.len() as u64 > limit {
            return Err(ApiError::Invalid("answer too large".into()));
        }
        Ok((code, body))
    }

    fn refused(code: u16) -> ApiError {
        match code {
            401 | 403 | 404 | 410 => ApiError::Refused(code),
            c => ApiError::Status(c),
        }
    }

    pub fn enroll(&self, token: &str, peer_key: &str) -> Result<Enrolled, ApiError> {
        if !valid_token(token) {
            return Err(ApiError::Invalid("the token is not a Mirage token".into()));
        }
        let body = serde_json::json!({ "peerKey": peer_key }).to_string();
        let resp = self
            .agent
            .post(format!("{}/v1/proxy/tunnel-enroll/{token}", self.base))
            .header("Mirage-Connect-Schema", SCHEMA)
            .header("User-Agent", &self.user_agent)
            .content_type("application/json")
            .send(body.as_bytes())
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        let (code, body) = Self::read(resp, MAX_BODY)?;
        if code != 200 {
            return Err(Self::refused(code));
        }
        parse_enrolled(&body)
    }

    pub fn config(&self, client_token: &str) -> Result<TunnelConfig, ApiError> {
        let resp = self
            .agent
            .get(format!("{}/v1/proxy/tunnel-client", self.base))
            .header("Mirage-Connect-Schema", SCHEMA)
            .header("User-Agent", &self.user_agent)
            .header("Authorization", &format!("Bearer {client_token}"))
            .call()
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(parse_retry_after);
        let (code, body) = Self::read(resp, MAX_BODY)?;
        if code == 429 {
            return Err(ApiError::RateLimited(retry_after));
        }
        if code != 200 {
            return Err(Self::refused(code));
        }
        Ok(TunnelConfig::from_json(&body)?)
    }

    pub fn status(&self, client_token: &str, hb: &Heartbeat) -> Result<(), ApiError> {
        let body = serde_json::to_string(hb).expect("heartbeat serializes");
        let resp = self
            .agent
            .post(format!("{}/v1/proxy/tunnel-client/status", self.base))
            .header("Mirage-Connect-Schema", SCHEMA)
            .header("User-Agent", &self.user_agent)
            .header("Authorization", &format!("Bearer {client_token}"))
            .content_type("application/json")
            .send(body.as_bytes())
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        // Read (and discard) at most 4 KiB; nothing in the answer is ever acted on.
        let (code, _) = Self::read(resp, MAX_STATUS_BODY).unwrap_or((0, Vec::new()));
        match code {
            200 | 204 => Ok(()),
            // The next heartbeat is a minute away anyway; nothing to retry.
            429 => Err(ApiError::RateLimited(None)),
            0 => Err(ApiError::Invalid("status answer too large".into())),
            c => Err(Self::refused(c)),
        }
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// The backend's address. Release builds always use `API_BASE`; a lab build (feature `lab`) may point at the
/// lab's mock backend with MIRAGE_CONNECT_API, plain HTTP included, which `enroll` also keeps in the state
/// directory (`lab-api`) for the service, whose environment the service manager sets.
pub fn base_url() -> String {
    #[cfg(feature = "lab")]
    {
        let v = std::env::var("MIRAGE_CONNECT_API")
            .ok()
            .or_else(|| std::fs::read_to_string(crate::state::default_dir().join("lab-api")).ok());
        if let Some(v) = v {
            return v.trim().trim_end_matches('/').to_owned();
        }
    }
    API_BASE.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::svc_tunnel_json;

    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123-_Z";

    #[test]
    fn token_shape() {
        assert!(valid_token(TOKEN));
        assert!(!valid_token(&TOKEN[1..]));
        assert!(!valid_token(&format!("{}/", &TOKEN[1..])));
        assert!(!valid_token(&format!("{}=", &TOKEN[1..])));
        assert!(!valid_token("../../../../../../../../../../../etc/passwd"));
    }

    #[test]
    fn parses_the_enroll_answer() {
        let body = format!(r#"{{"keyGen":1,"clientToken":"{TOKEN}","tunnel":{}}}"#, svc_tunnel_json());
        let e = parse_enrolled(body.as_bytes()).unwrap();
        assert_eq!(e.client_token, TOKEN);
        assert_eq!(e.config.service, "svc-tunnel");
    }

    #[test]
    fn todays_backend_is_unsupported() {
        assert!(matches!(parse_enrolled(br#"{"keyGen":2}"#), Err(ApiError::Unsupported)));
    }

    #[test]
    fn refuses_bad_enroll_answers() {
        let t = svc_tunnel_json();
        for body in [
            format!(r#"{{"keyGen":1,"clientToken":"short","tunnel":{t}}}"#),
            format!(r#"{{"keyGen":2,"clientToken":"{TOKEN}","tunnel":{t}}}"#),
            format!(r#"{{"keyGen":1,"clientToken":"{TOKEN}","tunnel":{t},"exec":"x"}}"#),
            format!(r#"{{"keyGen":1,"clientToken":"{TOKEN}","tunnel":{{"service":"x"}}}}"#),
            "[]".to_owned(),
        ] {
            assert!(matches!(parse_enrolled(body.as_bytes()), Err(ApiError::Invalid(_))), "{body}");
        }
    }

    #[test]
    fn heartbeat_wire_names() {
        let hb = Heartbeat {
            version: "0.1.0",
            os: "linux",
            data_plane: "kernel",
            state: "up",
            handshake_age_s: Some(12),
            rx_bytes: 1,
            tx_bytes: 2,
            lock: true,
            key_gen: 2,
            error: None,
        };
        assert_eq!(
            serde_json::to_string(&hb).unwrap(),
            r#"{"version":"0.1.0","os":"linux","dataPlane":"kernel","state":"up","handshakeAgeS":12,"rxBytes":1,"txBytes":2,"lock":true,"keyGen":2,"error":null}"#
        );
    }

    #[test]
    fn retry_after_seconds_only() {
        assert_eq!(parse_retry_after("37"), Some(Duration::from_secs(37)));
        assert_eq!(parse_retry_after(" 120 "), Some(Duration::from_secs(120)));
        assert_eq!(parse_retry_after("0"), Some(Duration::from_secs(1)));
        assert_eq!(parse_retry_after("999999"), Some(Duration::from_secs(3600)));
        for v in ["", "-5", "1.5", "Wed, 21 Oct 2026 07:28:00 GMT", "9999999999"] {
            assert_eq!(parse_retry_after(v), None, "{v}");
        }
    }

    #[test]
    fn release_client_is_https_only() {
        assert!(API_BASE.starts_with("https://"));
        #[cfg(not(feature = "lab"))]
        assert_eq!(base_url(), API_BASE);
    }
}
