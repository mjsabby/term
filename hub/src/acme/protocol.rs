//! The parts of ACME (RFC 8555) the hub needs: account, order,
//! TLS-ALPN-01 authorization (RFC 8737), finalize, download.
//!
//! JWS / JWK / account-key handling is adapted from certupdater: the
//! account key is P-384 and every request is signed with ES384.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::http::{HttpClient, Response};

/// The JWS algorithm of the account key: ECDSA on P-384 with SHA-384 (RFC 7518 §3.4).
const JWS_ALGORITHM: &str = "ES384";
/// The curve of the account key, as its JWK names it (RFC 7518 §6.2.1.1).
const JWK_CURVE: &str = "P-384";
/// Order profile to request when the server offers it (no client-auth EKU).
const PREFERRED_PROFILE: &str = "tlsserver";
/// How often a pending authorization / processing order is re-checked,
/// unless the server sends `Retry-After`.
const POLL_DELAY: Duration = Duration::from_secs(2);
/// Upper bound on polls per authorization or order.
const MAX_POLLS: u32 = 60;

fn base64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The ACME account key, a P-384 key that signs every request with ES384.
pub struct AccountKey {
    key: EcdsaKeyPair,
    /// The base64url-encoded affine coordinates of the public key, as they appear in its JWK.
    x: String,
    y: String,
}

impl AccountKey {
    /// A fresh key, plus its PKCS#8 (DER) encoding for persisting.
    pub fn generate() -> Result<(Self, Vec<u8>)> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| anyhow!("generate P-384 account key"))?;
        let der = pkcs8.as_ref().to_vec();
        Ok((Self::from_pkcs8(&der)?, der))
    }

    /// Load a PKCS#8 (DER) key, which must be P-384.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, der)
            .map_err(|e| anyhow!("ACME account key is not a P-384 PKCS#8 key: {e}"))?;
        // Uncompressed SEC1 point: 0x04 || X (48) || Y (48).
        let point = key.public_key().as_ref();
        if point.len() != 97 || point[0] != 0x04 {
            bail!("unexpected P-384 public key encoding");
        }
        let (x, y) = (base64url(&point[1..49]), base64url(&point[49..]));
        Ok(Self { key, x, y })
    }

    fn jwk(&self) -> Value {
        json!({ "crv": JWK_CURVE, "kty": "EC", "x": self.x, "y": self.y })
    }

    /// The account key's SHA-256 JWK thumbprint (RFC 7638, as RFC 8555 §8.1 requires): the digest
    /// of the required members in lexicographic order, without whitespace.
    pub fn thumbprint(&self) -> String {
        let jwk = format!(
            r#"{{"crv":"{JWK_CURVE}","kty":"EC","x":"{}","y":"{}"}}"#,
            self.x, self.y
        );
        base64url(&Sha256::digest(jwk.as_bytes()))
    }

    /// The key authorization for a challenge `token` (RFC 8555 §8.1).
    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }

    /// Signs `payload` into a flattened JWS JSON serialization (RFC 7515 §7.2.2).
    fn sign(&self, protected: &Value, payload: &str) -> Result<String> {
        let protected = base64url(protected.to_string().as_bytes());
        let payload = base64url(payload.as_bytes());
        // ES384: the SHA-384 digest is signed, and the signature is r || s (48 bytes each).
        let signature = self
            .key
            .sign(
                &SystemRandom::new(),
                format!("{protected}.{payload}").as_bytes(),
            )
            .map_err(|_| anyhow!("ES384 signing failed"))?;
        Ok(json!({
            "protected": protected,
            "payload": payload,
            "signature": base64url(signature.as_ref()),
        })
        .to_string())
    }
}

/// The resource URLs advertised by an ACME server's directory.
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
    profiles: Vec<String>,
}

pub struct Order {
    pub status: String,
    pub authorizations: Vec<String>,
    pub finalize: String,
    pub certificate: Option<String>,
    error: Option<String>,
}

pub struct Authorization {
    pub identifier: String,
    pub status: String,
    challenges: Vec<Challenge>,
}

pub struct Challenge {
    pub kind: String,
    pub url: String,
    pub token: String,
    error: Option<String>,
}

impl Authorization {
    pub fn tls_alpn_01(&self) -> Option<&Challenge> {
        self.challenges.iter().find(|c| c.kind == "tls-alpn-01")
    }

    fn errors(&self) -> String {
        let errs: Vec<&str> = self
            .challenges
            .iter()
            .filter_map(|c| c.error.as_deref())
            .collect();
        if errs.is_empty() {
            "no error detail".into()
        } else {
            errs.join("; ")
        }
    }
}

/// An ACME session with one server, signing as one account.
pub struct Acme<'k> {
    http: HttpClient,
    directory: Directory,
    key: &'k AccountKey,
    /// Account URL, used as the JWS `kid` once registered.
    kid: Option<String>,
    nonce: Option<String>,
}

impl<'k> Acme<'k> {
    pub async fn connect(
        http: HttpClient,
        directory_url: &str,
        key: &'k AccountKey,
    ) -> Result<Self> {
        let resp = http.request("GET", directory_url, None).await?;
        if !resp.is_success() {
            bail!("GET {directory_url}: HTTP {}: {}", resp.status, resp.text());
        }
        let dir: Value = serde_json::from_slice(&resp.body).context("parse ACME directory")?;
        let field = |name: &str| {
            json_string(&dir[name]).ok_or_else(|| anyhow!("ACME directory lacks {name}"))
        };
        let directory = Directory {
            new_nonce: field("newNonce")?,
            new_account: field("newAccount")?,
            new_order: field("newOrder")?,
            profiles: dir["meta"]["profiles"]
                .as_object()
                .map(|p| p.keys().cloned().collect())
                .unwrap_or_default(),
        };
        Ok(Self {
            http,
            directory,
            key,
            kid: None,
            nonce: None,
        })
    }

    async fn nonce(&mut self) -> Result<String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let url = self.directory.new_nonce.clone();
        let resp = self.http.request("HEAD", &url, None).await?;
        resp.header("Replay-Nonce")
            .map(str::to_string)
            .ok_or_else(|| anyhow!("HEAD {url}: no Replay-Nonce (HTTP {})", resp.status))
    }

    /// POSTs a JWS to `url`. `payload = None` is a POST-as-GET (RFC 8555 §6.3).
    /// Retries on `badNonce` with the fresh nonce the error carries.
    async fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Response> {
        let payload = payload.map(Value::to_string).unwrap_or_default();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let nonce = self.nonce().await?;
            let protected = match &self.kid {
                Some(kid) => {
                    json!({ "alg": JWS_ALGORITHM, "kid": kid, "nonce": nonce, "url": url })
                }
                None => {
                    json!({ "alg": JWS_ALGORITHM, "jwk": self.key.jwk(), "nonce": nonce, "url": url })
                }
            };
            let jws = self.key.sign(&protected, &payload)?;
            let resp = self
                .http
                .request("POST", url, Some(("application/jose+json", jws.as_bytes())))
                .await?;
            if let Some(n) = resp.header("Replay-Nonce") {
                self.nonce = Some(n.to_string());
            }
            if resp.is_success() {
                return Ok(resp);
            }
            let problem: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
            if problem["type"] == "urn:ietf:params:acme:error:badNonce" && attempt < 4 {
                tracing::debug!(url, attempt, "acme: badNonce, retrying with a fresh nonce");
                continue;
            }
            bail!("POST {url}: HTTP {}: {}", resp.status, resp.text());
        }
    }

    /// `newAccount`, which also returns the existing account for a known key.
    pub async fn register(&mut self, contact: Option<&str>) -> Result<()> {
        let mut payload = json!({ "termsOfServiceAgreed": true });
        if let Some(email) = contact {
            payload["contact"] = json!([format!("mailto:{email}")]);
        }
        let url = self.directory.new_account.clone();
        let resp = self.post(&url, Some(&payload)).await?;
        self.kid = Some(
            resp.header("Location")
                .ok_or_else(|| anyhow!("newAccount response has no Location"))?
                .to_string(),
        );
        Ok(())
    }

    /// `newOrder` for a single DNS identifier. Returns (order URL, order).
    pub async fn new_order(&mut self, domain: &str) -> Result<(String, Order)> {
        let mut payload = json!({ "identifiers": [{ "type": "dns", "value": domain }] });
        if self
            .directory
            .profiles
            .iter()
            .any(|p| p == PREFERRED_PROFILE)
        {
            payload["profile"] = json!(PREFERRED_PROFILE);
        }
        let url = self.directory.new_order.clone();
        let resp = self.post(&url, Some(&payload)).await?;
        let location = resp
            .header("Location")
            .ok_or_else(|| anyhow!("newOrder response has no Location"))?
            .to_string();
        Ok((location, parse_order(&resp.body)?))
    }

    pub async fn authorization(&mut self, url: &str) -> Result<Authorization> {
        let resp = self.post(url, None).await?;
        parse_authorization(&resp.body)
    }

    /// Tell the server the challenge response is ready, then wait until the
    /// authorization is valid.
    pub async fn validate(&mut self, authz_url: &str, challenge_url: &str) -> Result<()> {
        self.post(challenge_url, Some(&json!({}))).await?;
        for _ in 0..MAX_POLLS {
            let resp = self.post(authz_url, None).await?;
            let authz = parse_authorization(&resp.body)?;
            match authz.status.as_str() {
                "valid" => return Ok(()),
                "pending" => tokio::time::sleep(retry_after(&resp)).await,
                other => bail!(
                    "authorization for {} is {other}: {}",
                    authz.identifier,
                    authz.errors()
                ),
            }
        }
        bail!("authorization {authz_url} still pending after {MAX_POLLS} checks")
    }

    /// Submit the CSR, then wait until the order is valid. Returns the
    /// certificate URL.
    pub async fn finalize(
        &mut self,
        order_url: &str,
        finalize_url: &str,
        csr: &[u8],
    ) -> Result<String> {
        let resp = self
            .post(finalize_url, Some(&json!({ "csr": base64url(csr) })))
            .await?;
        let mut order = parse_order(&resp.body)?;
        let mut delay = retry_after(&resp);
        for _ in 0..MAX_POLLS {
            match order.status.as_str() {
                "valid" => {
                    return order
                        .certificate
                        .ok_or_else(|| anyhow!("valid order has no certificate URL"));
                }
                "processing" | "ready" | "pending" => {}
                other => bail!(
                    "order is {other}: {}",
                    order.error.as_deref().unwrap_or("no error detail")
                ),
            }
            tokio::time::sleep(delay).await;
            let resp = self.post(order_url, None).await?;
            delay = retry_after(&resp);
            order = parse_order(&resp.body)?;
        }
        bail!("order {order_url} not issued after {MAX_POLLS} checks")
    }

    /// Download the issued chain (PEM, leaf first).
    pub async fn certificate(&mut self, url: &str) -> Result<String> {
        let resp = self.post(url, None).await?;
        String::from_utf8(resp.body).context("certificate chain is not UTF-8 PEM")
    }
}

/// `Retry-After` (seconds) if present and sane, else [`POLL_DELAY`].
fn retry_after(resp: &Response) -> Duration {
    resp.header("Retry-After")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.clamp(1, 60)))
        .unwrap_or(POLL_DELAY)
}

fn json_string(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn problem_detail(value: &Value) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let kind = value["type"].as_str().unwrap_or("error");
    let detail = value["detail"].as_str().unwrap_or("");
    Some(format!("{kind}: {detail}"))
}

fn parse_order(body: &[u8]) -> Result<Order> {
    let v: Value = serde_json::from_slice(body).context("parse ACME order")?;
    Ok(Order {
        status: json_string(&v["status"]).ok_or_else(|| anyhow!("order lacks status"))?,
        authorizations: v["authorizations"]
            .as_array()
            .map(|a| a.iter().filter_map(json_string).collect())
            .unwrap_or_default(),
        finalize: json_string(&v["finalize"]).ok_or_else(|| anyhow!("order lacks finalize"))?,
        certificate: json_string(&v["certificate"]),
        error: problem_detail(&v["error"]),
    })
}

fn parse_authorization(body: &[u8]) -> Result<Authorization> {
    let v: Value = serde_json::from_slice(body).context("parse ACME authorization")?;
    let challenges = v["challenges"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| {
                    Some(Challenge {
                        kind: json_string(&c["type"])?,
                        url: json_string(&c["url"])?,
                        token: json_string(&c["token"]).unwrap_or_default(),
                        error: problem_detail(&c["error"]),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Authorization {
        identifier: json_string(&v["identifier"]["value"])
            .ok_or_else(|| anyhow!("authorization lacks identifier"))?,
        status: json_string(&v["status"]).ok_or_else(|| anyhow!("authorization lacks status"))?,
        challenges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};

    // Vectors from certupdater's tests: a .NET-exported P-384 PKCS#8 key and
    // its JWK coordinates / thumbprint as both .NET and Go compute them.
    const DOTNET_P384_PKCS8: &str = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAWdWTnDeePZuyHQEgHhxn8sD64h4w7tBgRFBILgd1RJbY7jzc1cK66ElrVCD/mdPahZANiAARQ3i5KhEsg6WsgQYkEQauISqV4ry4o9U6lCaJ8GplTxz2xzXDfBiTkWyf9bTa2hNWFSEajD+jjcRjNJWU4uC+Eo3nkfojJiYLDd3wPyQa5bUuKqBZd7RsTL9YdB4nDWZc=";
    const DOTNET_X: &str = "UN4uSoRLIOlrIEGJBEGriEqleK8uKPVOpQmifBqZU8c9sc1w3wYk5Fsn_W02toTV";
    const DOTNET_Y: &str = "hUhGow_o43EYzSVlOLgvhKN55H6IyYmCw3d8D8kGuW1LiqgWXe0bEy_WHQeJw1mX";
    const DOTNET_THUMBPRINT: &str = "sQSBL310tuzykJPXiE3APxTIDg-zGXMtIdXwyD7hyZk";
    const P256_PKCS8: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKMuARH3WfjBWilOnVTnyEP+iIN0/emM5/Y/YbtXkdfChRANCAAQXLsZCR3wkHMi9+8O5TiXGoVGVWfHHGUgiOyPd+BegyUKzNPD2YFRoT+ca83uTohQLUFVth8hZGX+nBZxYp8MN";

    fn der(b64: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap()
    }

    #[test]
    fn jwk_and_thumbprint_match_dotnet_and_go() {
        let key = AccountKey::from_pkcs8(&der(DOTNET_P384_PKCS8)).unwrap();
        assert_eq!(key.x, DOTNET_X);
        assert_eq!(key.y, DOTNET_Y);
        assert_eq!(key.thumbprint(), DOTNET_THUMBPRINT);
        assert_eq!(
            key.key_authorization("tok"),
            format!("tok.{DOTNET_THUMBPRINT}")
        );
    }

    #[test]
    fn refuses_non_p384_account_keys() {
        assert!(AccountKey::from_pkcs8(&der(P256_PKCS8)).is_err());
    }

    #[test]
    fn jws_is_es384_and_verifies() {
        let (key, pkcs8) = AccountKey::generate().unwrap();
        // Round-trips through its persisted form.
        let key2 = AccountKey::from_pkcs8(&pkcs8).unwrap();
        assert_eq!(key.thumbprint(), key2.thumbprint());

        let protected = json!({ "alg": JWS_ALGORITHM, "jwk": key.jwk(), "nonce": "n", "url": "u" });
        let jws: Value = serde_json::from_str(&key.sign(&protected, "{}").unwrap()).unwrap();
        let p = jws["protected"].as_str().unwrap();
        let body = jws["payload"].as_str().unwrap();
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jws["signature"].as_str().unwrap())
            .unwrap();
        assert_eq!(sig.len(), 96, "ES384 signatures are r || s");
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, key.key.public_key().as_ref())
            .verify(format!("{p}.{body}").as_bytes(), &sig)
            .unwrap();
        let header: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(p)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "ES384");
        assert_eq!(header["jwk"]["crv"], "P-384");
        // POST-as-GET: empty payload.
        let jws: Value = serde_json::from_str(&key.sign(&protected, "").unwrap()).unwrap();
        assert_eq!(jws["payload"], "");
    }

    #[test]
    fn parses_orders_and_authorizations() {
        let order = parse_order(
            br#"{"status":"pending","authorizations":["https://a/1"],"finalize":"https://f"}"#,
        )
        .unwrap();
        assert_eq!(order.authorizations, vec!["https://a/1"]);
        assert!(order.certificate.is_none());
        let authz = parse_authorization(
            br#"{"identifier":{"type":"dns","value":"h.example"},"status":"invalid",
                "challenges":[{"type":"http-01","url":"https://c/1","token":"t1"},
                {"type":"tls-alpn-01","url":"https://c/2","token":"t2",
                 "error":{"type":"urn:ietf:params:acme:error:tls","detail":"boom"}}]}"#,
        )
        .unwrap();
        let ch = authz.tls_alpn_01().unwrap();
        assert_eq!((ch.url.as_str(), ch.token.as_str()), ("https://c/2", "t2"));
        assert!(authz.errors().contains("boom"));
    }
}
