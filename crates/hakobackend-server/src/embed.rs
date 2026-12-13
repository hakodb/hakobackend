//! Server-side text embedding client (#130): talks to an external
//! embed-srv (hakomemory-embed-srv protocol: `GET /dim`, `POST /embed`).
//! The model lives in embed-srv; hakobackend stays a thin client. The
//! bearer token comes from `UB_EMBED_TOKEN` (env only, never config).

use std::fmt;
use std::time::Duration;

#[derive(Clone)]
pub struct EmbedClient {
    http: reqwest::Client,
    base: String,
    dim: Option<usize>,
}

#[derive(Debug)]
pub enum EmbedFail {
    Unavailable(String),
    Timeout,
    Bad(String),
    DimMismatch { want: usize, got: usize },
}

impl EmbedFail {
    pub fn code(&self) -> &'static str {
        match self {
            EmbedFail::Unavailable(_) => "embed_unavailable",
            EmbedFail::Timeout => "embed_timeout",
            EmbedFail::Bad(_) => "embed_bad_response",
            EmbedFail::DimMismatch { .. } => "embed_dim_mismatch",
        }
    }
}

impl fmt::Display for EmbedFail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EmbedFail::Unavailable(m) => write!(f, "embed service unavailable: {m}"),
            EmbedFail::Timeout => write!(f, "embed service timed out"),
            EmbedFail::Bad(m) => write!(f, "embed service bad response: {m}"),
            EmbedFail::DimMismatch { want, got } => {
                write!(f, "embed dim mismatch: configured {want}, service returned {got}")
            }
        }
    }
}

fn classify(e: reqwest::Error) -> EmbedFail {
    if e.is_timeout() {
        EmbedFail::Timeout
    } else if e.is_connect() {
        EmbedFail::Unavailable(e.to_string())
    } else {
        EmbedFail::Bad(e.to_string())
    }
}

impl EmbedClient {
    pub fn new(base: &str, dim: Option<usize>, timeout_ms: u64, token: Option<&str>) -> Result<Self, String> {
        let base = base.trim().trim_end_matches('/').to_string();
        if reqwest::Url::parse(&base).is_err() {
            return Err(format!("[embed] url '{base}' is not a valid URL"));
        }
        let mut builder = reqwest::Client::builder().timeout(Duration::from_millis(timeout_ms));
        if let Some(t) = token {
            let mut v = reqwest::header::HeaderValue::from_str(&format!("Bearer {t}"))
                .map_err(|e| format!("[embed] UB_EMBED_TOKEN is not a valid header value: {e}"))?;
            v.set_sensitive(true);
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::AUTHORIZATION, v);
            builder = builder.default_headers(headers);
        }
        let http = builder.build().map_err(|e| format!("[embed] client build failed: {e}"))?;
        Ok(Self { http, base, dim })
    }

    pub fn dim(&self) -> Option<usize> {
        self.dim
    }

    pub fn with_dim(mut self, dim: usize) -> Self {
        self.dim = Some(dim);
        self
    }

    async fn get_json(&self, path: &str) -> Result<serde_json::Value, EmbedFail> {
        let resp = self
            .http
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .map_err(classify)?;
        self.finish(resp, path).await
    }

    async fn post_json(&self, path: &str, body: serde_json::Value) -> Result<serde_json::Value, EmbedFail> {
        let resp = self
            .http
            .post(format!("{}{path}", self.base))
            .json(&body)
            .send()
            .await
            .map_err(classify)?;
        self.finish(resp, path).await
    }

    async fn finish(&self, resp: reqwest::Response, path: &str) -> Result<serde_json::Value, EmbedFail> {
        let status = resp.status();
        if !status.is_success() {
            return Err(EmbedFail::Bad(format!("embed service {path} HTTP {status}")));
        }
        resp.json().await.map_err(classify)
    }

    /// `GET /dim` → reported embedding dimension.
    pub async fn probe_dim(&self) -> Result<usize, EmbedFail> {
        let v = self.get_json("/dim").await?;
        v.get("dim")
            .and_then(|d| d.as_u64())
            .map(|d| d as usize)
            .ok_or_else(|| EmbedFail::Bad("embed /dim response missing numeric dim".into()))
    }

    /// Embed one text. The returned vector length is validated against
    /// the service-reported dim and, when configured, the expected dim —
    /// a wrong-dim vector is never handed to the driver.
    pub async fn embed_one(&self, text: &str) -> Result<Vec<f32>, EmbedFail> {
        let v = self.post_json("/embed", serde_json::json!({ "texts": [text] })).await?;
        let resp_dim = v
            .get("dim")
            .and_then(|d| d.as_u64())
            .ok_or_else(|| EmbedFail::Bad("embed /embed response missing numeric dim".into()))? as usize;
        if let Some(want) = self.dim {
            if resp_dim != want {
                return Err(EmbedFail::DimMismatch { want, got: resp_dim });
            }
        }
        let arr = v
            .get("vectors")
            .and_then(|x| x.as_array())
            .ok_or_else(|| EmbedFail::Bad("embed /embed response missing vectors array".into()))?;
        let first = arr
            .first()
            .and_then(|x| x.as_array())
            .ok_or_else(|| EmbedFail::Bad("embed /embed returned no vectors".into()))?;
        if first.len() != resp_dim {
            return Err(EmbedFail::Bad(format!(
                "embed vector has {} dims, header says {resp_dim}",
                first.len()
            )));
        }
        let mut out = Vec::with_capacity(first.len());
        for x in first {
            let f = x
                .as_f64()
                .ok_or_else(|| EmbedFail::Bad("embed vector has a non-numeric entry".into()))? as f32;
            if !f.is_finite() {
                return Err(EmbedFail::Bad("embed vector has a non-finite entry".into()));
            }
            out.push(f);
        }
        Ok(out)
    }
}

/// Build the embed client from the `[embed]` section (#130): absent
/// section = disabled. Startup probe: reported dim ≠ configured dim is
/// a hard error (wrong-dim vectors silently corrupt relevance);
/// unreachable service warns loudly and boots anyway — text endpoints
/// 502 until it responds, numeric serving is unaffected.
pub async fn build_embed(sec: Option<&crate::config::EmbedSection>) -> Result<Option<EmbedClient>, String> {
    let Some(sec) = sec else { return Ok(None) };
    let url = sec
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("[embed] url is required when [embed] is present")?;
    let timeout_ms = sec.timeout_ms.unwrap_or(5_000).clamp(100, 60_000);
    let token = std::env::var("UB_EMBED_TOKEN").ok().filter(|t| !t.is_empty());
    let client = EmbedClient::new(url, sec.dim, timeout_ms, token.as_deref())?;
    match client.probe_dim().await {
        Ok(reported) => {
            if let Some(want) = sec.dim {
                if want != reported {
                    return Err(format!("[embed] dim {want} != embed service dim {reported} at {url}"));
                }
            }
            Ok(Some(client.with_dim(reported)))
        }
        Err(e) => {
            eprintln!(
                "[ub] WARNING: embed service at {url} unreachable at startup ({e}); \
                 text-search endpoints will 502 until it responds"
            );
            Ok(Some(client))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct Stub {
        base: String,
        handle: tokio::task::JoinHandle<()>,
    }

    /// Canned embed-srv: `delay` applies to /embed only.
    async fn stub(dim_json: &str, embed_json: &str, delay: Duration) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dim_json = dim_json.to_string();
        let embed_json = embed_json.to_string();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let dim_json = dim_json.clone();
                let embed_json = embed_json.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    // Read headers + body (requests are tiny).
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    loop {
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() > 64 {
                            // Body may still be in flight; one extra read settles it.
                            if tokio::time::Instant::now() > deadline {
                                break;
                            }
                        }
                        match tokio::time::timeout(Duration::from_millis(200), sock.read(&mut tmp)).await {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                        }
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).to_string();
                    let (status, payload) = if head.contains("/dim") {
                        (200, dim_json)
                    } else if head.contains("/embed") {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        (200, embed_json)
                    } else {
                        (404, "{\"error\":\"not found\"}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        Stub { base: format!("http://127.0.0.1:{port}"), handle }
    }

    #[tokio::test]
    async fn probe_and_embed_ok() {
        let s = stub("{\"dim\":3}", "{\"dim\":3,\"vectors\":[[1.0,2.0,3.0]]}", Duration::ZERO).await;
        let client = EmbedClient::new(&s.base, None, 2_000, None).unwrap();
        assert_eq!(client.probe_dim().await.unwrap(), 3);
        let v = client.embed_one("hello").await.unwrap();
        assert_eq!(v, vec![1.0f32, 2.0, 3.0]);
        s.handle.abort();
    }

    #[tokio::test]
    async fn dim_mismatch_rejected() {
        let s = stub("{\"dim\":3}", "{\"dim\":3,\"vectors\":[[1.0,2.0,3.0]]}", Duration::ZERO).await;
        let client = EmbedClient::new(&s.base, Some(2), 2_000, None).unwrap();
        match client.embed_one("hello").await {
            Err(EmbedFail::DimMismatch { want: 2, got: 3 }) => {}
            other => panic!("expected DimMismatch, got {other:?}"),
        }
        s.handle.abort();
    }

    #[tokio::test]
    async fn unreachable_is_unavailable() {
        // Bind then drop to get a definitely-closed port.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let client = EmbedClient::new(&format!("http://127.0.0.1:{port}"), None, 500, None).unwrap();
        match client.probe_dim().await {
            Err(EmbedFail::Unavailable(_)) => {}
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn slow_service_times_out() {
        let s = stub("{\"dim\":3}", "{\"dim\":3,\"vectors\":[[1.0,2.0,3.0]]}", Duration::from_millis(400)).await;
        let client = EmbedClient::new(&s.base, None, 50, None).unwrap();
        match client.embed_one("hello").await {
            Err(EmbedFail::Timeout) => {}
            other => panic!("expected Timeout, got {other:?}"),
        }
        s.handle.abort();
    }
}
