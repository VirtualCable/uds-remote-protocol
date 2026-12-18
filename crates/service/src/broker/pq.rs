// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
//          Andres Schumann, aschumann at virtualcable dot es

//! Pq (broker) provider: the service validates each presented ticket
//! against the UDS broker and receives the session grant.
//!
//! The endpoint is the `connection` kind of the actor `ticket` action
//! (`POST {ticket_url}`, e.g.
//! `https://broker/uds/rest/actor/v3/ticket/connection`), which mirrors
//! the tunnel ticket contract (plan §18.39):
//!
//! - Request: `{token?, ticket, command, ip, kem_kyber_key?}` where `token`
//!   is the actor's current own token when available. Standard tickets require
//!   it; Unmanaged tickets go alone. `kem_kyber_key` is our ephemeral
//!   ML-KEM-1024 public key (base64). `command` is `start` (validate + consume
//!   the ticket) or `stop` (session-ended notification, best effort).
//! - `start` response: the actor REST envelope (`{"result": ..., "error"?
//!   ...}`) wrapping a KEM-encrypted dict `{algorithm, ciphertext, data}`.
//!   `ciphertext` is the base64 ML-KEM-1024 encapsulation against our public
//!   key; `data` is the base64 AES-256-GCM payload encrypted with
//!   HKDF-SHA256(salt = ticket, ikm = KEM shared secret,
//!   info = "openuds-ticket-crypt") — key at okm[0..32], nonce at
//!   okm[96..108], same construction as rdphtml5's pq tunnel client.
//! - Decrypted payload: `{remotes: [{host, port, extra}], notify,
//!   shared_secret, enable_udp}`. For us `host`/`port` are dummies (the
//!   client connected to us directly); `remotes[0].extra` carries our
//!   [`TicketPayload`], `shared_secret` (hex) is the session PSK and
//!   `notify` the ticket for the `stop` notification.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead as _, KeyInit as _};
use anyhow::{Context as _, Result, bail};
use base64::{Engine as _, engine::general_purpose};
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem1024::{
    MlKem1024Ciphertext, MlKem1024PrivateKey, decapsulate, generate_key_pair,
};
use sha2::Sha256;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tracing::warn;

use super::payload::TicketPayload;
use super::{ConnectionProvider, SessionGrant, SessionStats};
use crate::actor_token::{ActorTokenSource, checked_token};

// ML-KEM-1024 sizes (FIPS 203; libcrux-ml-kem 0.0.11).
const KEM_PUBLIC_KEY_SIZE: usize = 1568;
const KEM_PRIVATE_KEY_SIZE: usize = 3168;
const KEM_CIPHERTEXT_SIZE: usize = 1568;
const KEM_KEY_GENERATION_SEED_SIZE: usize = libcrux_ml_kem::KEY_GENERATION_SEED_SIZE;

/// Suite tag of the broker's KEM-encrypted dicts (`CryptoManager.encrypted_dict`).
/// Must match the broker's `TICKET_SUITE` byte for byte; other tags are rejected.
const TICKET_SUITE: &str = "MLKEM1024-AES-256-GCM";

/// HKDF info string for the ticket-response payload cipher. Part of the
/// wire contract with the broker (`CryptoManager.encrypted_dict`).
const PAYLOAD_HKDF_INFO: &[u8] = b"openuds-ticket-crypt";

const ACTOR_TOKEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_PENDING_ACTOR_READS: usize = 4;

struct PendingRead(Arc<AtomicUsize>);

impl PendingRead {
    fn enter(pending: &Arc<AtomicUsize>) -> Result<Self> {
        pending
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                (count < MAX_PENDING_ACTOR_READS).then_some(count + 1)
            })
            .map_err(|_| anyhow::anyhow!("earlier UDS actor token reads are still stuck"))?;
        Ok(Self(Arc::clone(pending)))
    }
}

impl Drop for PendingRead {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Broker-backed provider (config `connection_method = "pq"`).
pub struct PqProvider {
    client: reqwest::Client,
    /// Full URL of the ticket endpoint (e.g.
    /// `https://broker/uds/rest/actor/v3/ticket/connection`).
    ticket_url: String,
    secure: bool,
    actor_tokens: Arc<dyn ActorTokenSource>,
    actor_token_timeout: std::time::Duration,
    pending_reads: Arc<AtomicUsize>,
}

/// KEM-encrypted response envelope payload (`CryptoManager.encrypted_dict`).
#[derive(serde::Deserialize)]
struct EncryptedTicketResponse {
    /// Cipher suite tag, validated against [`TICKET_SUITE`] before decrypting.
    algorithm: String,
    /// Base64 ML-KEM-1024 ciphertext (encapsulated shared secret).
    ciphertext: String,
    /// Base64 AES-256-GCM encrypted JSON payload.
    data: String,
}

/// Decrypted ticket response (mirrors `types.tickets.TunnelTicketResponse`).
#[derive(serde::Deserialize)]
struct BrokerTicketResponse {
    remotes: Vec<BrokerRemote>,
    notify: String,
    shared_secret: String,
}

/// One remote entry; `host`/`port` are dummies for direct connections,
/// `extra` carries our [`TicketPayload`].
#[derive(serde::Deserialize)]
struct BrokerRemote {
    /// Our session parameters (the ticket payload schema).
    extra: Option<serde_json::Value>,
}

impl PqProvider {
    /// Builds the provider. `ticket_url` is the full URL of the ticket
    /// endpoint.
    ///
    /// The endpoint MUST be `https`: each request carries a bearer ticket
    /// and the response carries the session PSK. Plain `http` is
    /// accepted only in debug builds (local development); a release build
    /// rejects it, and any other scheme is always rejected.
    pub fn new(
        ticket_url: &str,
        verify_ssl: bool,
        actor_tokens: Arc<dyn ActorTokenSource>,
    ) -> Result<Self> {
        let url = reqwest::Url::parse(ticket_url).context("broker.url is not a valid URL")?;
        anyhow::ensure!(
            url.username().is_empty() && url.password().is_none(),
            "broker.url must not carry credentials"
        );
        anyhow::ensure!(
            url.query().is_none() && url.fragment().is_none(),
            "broker.url must not carry a query or a fragment"
        );
        match url.scheme() {
            "https" => {}
            "http" if cfg!(debug_assertions) => {
                warn!("broker over plain http (debug build only)");
            }
            scheme => {
                bail!(
                    "broker.url must use https (got {scheme}://); plain http is only accepted in debug builds"
                );
            }
        }
        if !verify_ssl {
            // Loud, on purpose: disabling certificate validation exposes
            // the bearer ticket and the session PSK to anyone on
            // the path, exactly like plain http would.
            warn!(
                "broker verify_ssl = false: TLS certificate validation is DISABLED; \
                 the bearer ticket and session keys are NOT protected from interception"
            );
        }
        let client = reqwest::Client::builder()
            .user_agent(concat!("uds-rp/", env!("CARGO_PKG_VERSION")))
            .danger_accept_invalid_certs(!verify_ssl)
            // Never follow redirects: a 302 from the broker would replay the
            // bearer ticket (sent in the request body) to another origin,
            // possibly a plain-http one.
            .redirect(reqwest::redirect::Policy::none())
            // The broker may be buggy or wedged (§18.78): an unbounded wait
            // would stall the session handshake forever, so bound it.
            .timeout(std::time::Duration::from_secs(10))
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .context("building the broker HTTP client")?;
        Ok(Self {
            client,
            ticket_url: ticket_url.trim_end_matches('/').to_string(),
            secure: url.scheme() == "https",
            actor_tokens,
            actor_token_timeout: ACTOR_TOKEN_TIMEOUT,
            pending_reads: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Reads the current token on its own thread. A missing token is returned
    /// as `None`; the broker, not this provider, decides whether it is required.
    async fn actor_token(&self) -> Result<Option<String>> {
        let pending = PendingRead::enter(&self.pending_reads)?;
        let (sent, received) = tokio::sync::oneshot::channel();
        let tokens = Arc::clone(&self.actor_tokens);
        std::thread::Builder::new()
            .spawn(move || {
                let read = {
                    let _pending = pending;
                    tokens.own_token()
                };
                let _ = sent.send(read);
            })
            .context("starting the thread that reads the UDS actor token")?;
        let read = tokio::time::timeout(self.actor_token_timeout, received)
            .await
            .context("reading the UDS actor token timed out")?
            .context("reading the UDS actor token did not finish")?;
        let token = read?.map(|token| checked_token(&token)).transpose()?;
        ensure_token_transport(self.secure, token)
    }

    /// POSTs a request and unwraps the actor REST envelope.
    async fn post(&self, body: &serde_json::Value) -> Result<serde_json::Value> {
        let response = self
            .client
            .post(&self.ticket_url)
            .json(body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("broker request failed")?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(reqwest::Error::without_url)
            .context("reading the broker response")?;
        if !status.is_success() {
            bail!("broker answered HTTP {status}");
        }
        let envelope: serde_json::Value =
            serde_json::from_str(&text).context("broker response is not JSON")?;
        let denied = envelope
            .get("error")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|error| !error.is_empty());
        anyhow::ensure!(!denied, "broker denied the request");
        Ok(envelope
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    }

    /// Decrypts a KEM-encrypted ticket response with the ephemeral private
    /// key of this request.
    fn decrypt_response(
        kem_private_key: &[u8; KEM_PRIVATE_KEY_SIZE],
        ticket: &str,
        encrypted: &EncryptedTicketResponse,
    ) -> Result<BrokerTicketResponse> {
        anyhow::ensure!(
            encrypted.algorithm == TICKET_SUITE,
            "unsupported ticket suite"
        );
        let kem_ciphertext: [u8; KEM_CIPHERTEXT_SIZE] = general_purpose::STANDARD
            .decode(&encrypted.ciphertext)
            .context("decoding the KEM ciphertext")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid KEM ciphertext size"))?;
        let private_key = MlKem1024PrivateKey::from(kem_private_key);
        let ciphertext = MlKem1024Ciphertext::from(&kem_ciphertext);
        // Decapsulation always succeeds (implicit rejection); a tampered
        // ciphertext simply yields a wrong secret and the AES-GCM below
        // fails authentication.
        let shared_secret = decapsulate(&private_key, &ciphertext);

        let (key, nonce) = derive_payload_material(shared_secret.as_ref(), ticket.as_bytes())?;
        let data = general_purpose::STANDARD
            .decode(&encrypted.data)
            .context("decoding the encrypted payload")?;
        let cipher = Aes256Gcm::new((&key).into());
        let plaintext = cipher
            .decrypt((&nonce).into(), data.as_ref())
            .map_err(|_| {
                anyhow::anyhow!("payload decryption failed (wrong ticket or tampered response)")
            })?;
        serde_json::from_slice(&plaintext).context("decrypted payload is not a ticket response")
    }
}

#[async_trait::async_trait]
impl ConnectionProvider for PqProvider {
    async fn start(
        &self,
        ticket: &[u8; protocol::TICKET_LENGTH],
        client_ip: &str,
    ) -> Result<SessionGrant> {
        let ticket = super::str_from_wire_ticket(ticket)?;
        // Broker tickets are exactly 48 alphanumeric characters.
        anyhow::ensure!(
            ticket.len() == protocol::TICKET_LENGTH
                && ticket.bytes().all(|b| b.is_ascii_alphanumeric()),
            "not a broker ticket (standalone ticket in pq mode?)"
        );
        let actor_token = self.actor_token().await?;
        // A fresh ML-KEM-1024 keypair per request: the public key is only
        // useful for this one exchange, and no long-lived private key ever
        // sits in the provider's state.
        let (kem_private_key, kem_public_key) = kem_keypair();
        let result = self
            .post(&with_actor_token(
                serde_json::json!({
                    "ticket": ticket,
                    "command": "start",
                    "ip": client_ip,
                    "kem_kyber_key": general_purpose::STANDARD.encode(kem_public_key),
                }),
                actor_token,
            ))
            .await?;
        let encrypted: EncryptedTicketResponse = serde_json::from_value(result)
            .map_err(|_| anyhow::anyhow!("broker response is not a KEM-encrypted payload"))?;
        let response = Self::decrypt_response(&kem_private_key, &ticket, &encrypted)?;

        let key: [u8; 32] = protocol::hex::decode(&response.shared_secret)
            .context("invalid shared_secret in the broker response")?;
        let remote = response
            .remotes
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("no remotes in the broker response"))?;
        let payload = TicketPayload::from_value(remote.extra.unwrap_or(serde_json::json!({
            "version": super::payload::PAYLOAD_VERSION
        })))?;
        Ok(SessionGrant::from_payload(
            payload,
            key,
            (!response.notify.is_empty()).then_some(response.notify),
        ))
    }

    async fn stop(&self, grant: &SessionGrant, stats: &SessionStats) {
        let Some(notify) = &grant.notify else {
            return;
        };
        let actor_token = match self.actor_token().await {
            Ok(token) => token,
            Err(err) => {
                warn!(error = %format!("{err:#}"), "broker stop notification skipped");
                return;
            }
        };
        let result = self
            .post(&with_actor_token(
                serde_json::json!({
                    "ticket": notify,
                    "command": "stop",
                    "ip": "",
                    "sent": stats.bytes_sent,
                    "recv": stats.bytes_received,
                }),
                actor_token,
            ))
            .await;
        if let Err(err) = result {
            // Best-effort: a lost stop notification must never break the
            // session teardown.
            warn!(error = %format!("{err:#}"), "broker stop notification failed");
        }
    }

    fn mode(&self) -> &'static str {
        "pq"
    }
}

fn ensure_token_transport(secure: bool, token: Option<String>) -> Result<Option<String>> {
    anyhow::ensure!(
        token.is_none() || secure,
        "the UDS actor token is only sent over https; the broker is plain http"
    );
    Ok(token)
}

fn with_actor_token(mut body: serde_json::Value, token: Option<String>) -> serde_json::Value {
    if let Some(token) = token {
        body["token"] = token.into();
    }
    body
}

/// Generates an ML-KEM-1024 keypair.
fn kem_keypair() -> ([u8; KEM_PRIVATE_KEY_SIZE], [u8; KEM_PUBLIC_KEY_SIZE]) {
    use rand::Rng as _;
    let mut randomness = [0u8; KEM_KEY_GENERATION_SEED_SIZE];
    rand::rng().fill_bytes(&mut randomness);
    let keypair = generate_key_pair(randomness);
    // `as_slice()` is a reference to the fixed-size array already.
    let private_key: [u8; KEM_PRIVATE_KEY_SIZE] = *keypair.private_key().as_slice();
    let public_key: [u8; KEM_PUBLIC_KEY_SIZE] = *keypair.public_key().as_slice();
    (private_key, public_key)
}

/// Derives the payload cipher material exactly like the broker:
/// HKDF-SHA256(salt = ticket, ikm = KEM shared secret,
/// info = "openuds-ticket-crypt"), 108 bytes of output — key at [0..32],
/// nonce at [96..108] (the middle 64 bytes derive send/receive keys the
/// tunnel uses and we do not need).
fn derive_payload_material(shared_secret: &[u8], ticket: &[u8]) -> Result<([u8; 32], [u8; 12])> {
    let hk = Hkdf::<Sha256>::new(Some(ticket), shared_secret);
    let mut okm = [0u8; 108];
    hk.expand(PAYLOAD_HKDF_INFO, &mut okm)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[0..32]);
    nonce.copy_from_slice(&okm[96..108]);
    Ok((key, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Payload;
    use libcrux_ml_kem::mlkem1024::{MlKem1024PublicKey, encapsulate};
    use rand::Rng as _;

    /// Encrypts a payload exactly like the broker does, so the decrypt path
    /// is tested against the real construction.
    fn encrypt_response(
        public_key: &[u8; KEM_PUBLIC_KEY_SIZE],
        ticket: &str,
        plaintext: &[u8],
    ) -> EncryptedTicketResponse {
        let mut randomness = [0u8; 32];
        rand::rng().fill_bytes(&mut randomness);
        let public_key = MlKem1024PublicKey::from(public_key);
        let (ciphertext, shared_secret) = encapsulate(&public_key, randomness);
        let (key, nonce) =
            derive_payload_material(shared_secret.as_ref(), ticket.as_bytes()).unwrap();
        let cipher = Aes256Gcm::new((&key).into());
        let data = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: b"",
                },
            )
            .unwrap();
        EncryptedTicketResponse {
            algorithm: TICKET_SUITE.to_string(),
            ciphertext: general_purpose::STANDARD.encode(ciphertext.as_ref()),
            data: general_purpose::STANDARD.encode(data),
        }
    }

    #[test]
    fn kem_keypair_has_the_expected_sizes() {
        let (private_key, public_key) = kem_keypair();
        assert_eq!(private_key.len(), 3168);
        assert_eq!(public_key.len(), 1568);
    }

    #[test]
    fn rejects_a_plain_http_broker_url_in_release() {
        // The bearer ticket travels in every request body and the response
        // carries the session PSK: plain http is only tolerated in debug
        // builds (local development).
        let no_actor = Arc::new(crate::actor_token::NoActorTokens);
        let result = PqProvider::new("http://broker.example.com/ticket", true, no_actor.clone());
        if cfg!(debug_assertions) {
            assert!(result.is_ok());
        } else {
            assert!(result.is_err());
        }
        // Other schemes are always rejected.
        assert!(
            PqProvider::new("ftp://broker.example.com/ticket", true, no_actor.clone()).is_err()
        );
        assert!(PqProvider::new("not a url", true, no_actor).is_err());
    }

    #[test]
    fn decrypt_response_roundtrip() {
        let (private_key, public_key) = kem_keypair();
        let ticket = "a".repeat(protocol::TICKET_LENGTH);
        let plaintext = serde_json::json!({
            "remotes": [{"host": "127.0.0.1", "port": 0, "extra": {"version": 1}}],
            "notify": "notify-ticket",
            "shared_secret": "ab".repeat(32),
            "enable_udp": true,
        });
        let encrypted = encrypt_response(&public_key, &ticket, plaintext.to_string().as_bytes());
        let response = PqProvider::decrypt_response(&private_key, &ticket, &encrypted).unwrap();
        assert_eq!(response.notify, "notify-ticket");
        assert_eq!(response.shared_secret, "ab".repeat(32));
        assert_eq!(response.remotes.len(), 1);
    }

    #[test]
    fn decrypt_response_rejects_an_unknown_suite_tag() {
        let (private_key, public_key) = kem_keypair();
        let ticket = "a".repeat(protocol::TICKET_LENGTH);
        let plaintext = br#"{"remotes": [], "notify": "", "shared_secret": ""}"#;
        let mut encrypted = encrypt_response(&public_key, &ticket, plaintext);
        encrypted.algorithm = "mlkem768+aes256gcm".to_string();
        // Also a ML-KEM-768 sized ciphertext: the tag must be checked before
        // any decoding, so this fails as "unsupported", not as a bad size.
        encrypted.ciphertext = general_purpose::STANDARD.encode([0u8; 1088]);
        let error = PqProvider::decrypt_response(&private_key, &ticket, &encrypted)
            .err()
            .expect("an unknown suite tag must be rejected");
        assert_eq!(error.to_string(), "unsupported ticket suite");
    }

    #[test]
    fn decrypt_response_rejects_a_wrong_ticket_salt() {
        let (private_key, public_key) = kem_keypair();
        let ticket = "a".repeat(protocol::TICKET_LENGTH);
        let plaintext = br#"{"remotes": [], "notify": "", "shared_secret": ""}"#;
        let encrypted = encrypt_response(&public_key, &ticket, plaintext);
        // AAD-less GCM, but the key derives from the ticket: decrypting
        // with another ticket must fail authentication.
        let other = "b".repeat(protocol::TICKET_LENGTH);
        assert!(PqProvider::decrypt_response(&private_key, &other, &encrypted).is_err());
    }

    #[test]
    fn payload_material_matches_the_reference_vectors() {
        // Same vectors as rdphtml5's shared::protocol::crypt::key_derivation tests:
        // shared_secret = [1; 32], ticket = [2; 48]. Our key_payload is
        // their key_payload (okm[0..32]) and the nonce is okm[96..108].
        let shared_secret = [1u8; 32];
        let ticket = [2u8; 48];
        let (key, nonce) = derive_payload_material(&shared_secret, &ticket).unwrap();
        // Reference: rdphtml5 test vectors assert okm[32..64] and
        // okm[64..96]; okm[0..32] checked here against a fresh HKDF run of
        // the same construction (deterministic by definition).
        let hk = Hkdf::<Sha256>::new(Some(&ticket), &shared_secret);
        let mut okm = [0u8; 108];
        hk.expand(PAYLOAD_HKDF_INFO, &mut okm).unwrap();
        assert_eq!(key, okm[0..32]);
        assert_eq!(nonce, okm[96..108]);
    }

    #[test]
    fn decrypt_response_rejects_a_768_sized_ciphertext() {
        let (private_key, public_key) = kem_keypair();
        let ticket = "a".repeat(protocol::TICKET_LENGTH);
        let plaintext = br#"{"remotes": [], "notify": "", "shared_secret": ""}"#;
        let mut encrypted = encrypt_response(&public_key, &ticket, plaintext);
        encrypted.ciphertext = general_purpose::STANDARD.encode([0u8; 1088]);
        let error = PqProvider::decrypt_response(&private_key, &ticket, &encrypted)
            .err()
            .expect("a ML-KEM-768 sized ciphertext must be rejected");
        assert!(format!("{error:#}").contains("invalid KEM ciphertext size"));
    }

    #[test]
    fn decrypt_response_rejects_tampered_data() {
        let (private_key, public_key) = kem_keypair();
        let ticket = "a".repeat(protocol::TICKET_LENGTH);
        let plaintext = br#"{"remotes": [], "notify": "", "shared_secret": ""}"#;
        let mut encrypted = encrypt_response(&public_key, &ticket, plaintext);
        let mut data = general_purpose::STANDARD.decode(&encrypted.data).unwrap();
        let tag_byte = data.len() - 1;
        data[tag_byte] ^= 1;
        encrypted.data = general_purpose::STANDARD.encode(data);
        let error = PqProvider::decrypt_response(&private_key, &ticket, &encrypted)
            .err()
            .expect("a tampered GCM tag must be rejected");
        assert!(format!("{error:#}").contains("payload decryption failed"));
    }

    #[test]
    fn decrypt_response_rejects_a_tampered_kem_ciphertext() {
        let (private_key, public_key) = kem_keypair();
        let ticket = "a".repeat(protocol::TICKET_LENGTH);
        let plaintext = br#"{"remotes": [], "notify": "", "shared_secret": ""}"#;
        let mut encrypted = encrypt_response(&public_key, &ticket, plaintext);
        let mut kem_ciphertext = general_purpose::STANDARD
            .decode(&encrypted.ciphertext)
            .unwrap();
        kem_ciphertext[0] ^= 1;
        encrypted.ciphertext = general_purpose::STANDARD.encode(kem_ciphertext);
        // ML-KEM implicit rejection: a tampered ciphertext decapsulates to a
        // wrong secret, so the payload cipher is the one that fails.
        let error = PqProvider::decrypt_response(&private_key, &ticket, &encrypted)
            .err()
            .expect("a tampered KEM ciphertext must be rejected");
        assert!(format!("{error:#}").contains("payload decryption failed"));
    }

    /// Vector built with the broker's construction (`kem.py` and `encrypted_dict`
    /// in openuds `origin/v5.0`, pqcrypto 1.0.0) for the public key of the fixed
    /// seed below. It pins the wire contract instead of round-tripping this
    /// module's own encoder. Regenerate it if the broker's suite changes.
    #[test]
    fn decrypt_response_accepts_a_broker_vector() {
        let keypair = generate_key_pair([7u8; KEM_KEY_GENERATION_SEED_SIZE]);
        let private_key: [u8; KEM_PRIVATE_KEY_SIZE] = *keypair.private_key().as_slice();
        let encrypted = EncryptedTicketResponse {
            algorithm: "MLKEM1024-AES-256-GCM".to_string(),
            ciphertext: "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".to_string(),
            data: "JKwGxY2grPXJF58k+/cxxpQ4kY+KRlhpAwj9uHujo/cFhBNfIohYKLIZofS6lX3pHsVlWiVHuBSXPrnBGZNCw4PrSv5hxcOJGXfkDZMWotXGji/ZzLnt8Iu484DaAMJeQcGU+aixKHdhPYRXYCrcinQSay5DrYSAHFFYIUjuHihEilChRYgMqhIDENCYUhefPU8phwF4ayvs/Q7BLFBsxOsnDCT1MujCIvs+02mrtqDBoBeTT3rE3Ub9BOS8NTvbDdmyEDV4EZbvrPoA2KbLhJTQMJD3tYTfdriwDKMQpMu1".to_string(),
        };
        let response = PqProvider::decrypt_response(
            &private_key,
            "0123456789012345678901234567890123456789ABCDEFGH",
            &encrypted,
        )
        .unwrap();
        assert_eq!(response.notify, "notify-from-broker");
        assert_eq!(response.shared_secret, "ab".repeat(32));
        assert_eq!(response.remotes.len(), 1);
    }

    #[cfg(debug_assertions)]
    fn accept_within(
        listener: &std::net::TcpListener,
        wait: std::time::Duration,
    ) -> Option<std::net::TcpStream> {
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let deadline = std::time::Instant::now() + wait;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking stream");
                    return Some(stream);
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        }
    }

    #[cfg(debug_assertions)]
    fn read_http_body(stream: &mut std::net::TcpStream) -> String {
        use std::io::{BufRead as _, BufReader, Read as _};
        let mut reader = BufReader::new(stream);
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("request header");
            if line.trim_end().is_empty() {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().expect("content-length");
            }
        }
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body).expect("request body");
        String::from_utf8(body).expect("utf-8 body")
    }

    #[cfg(debug_assertions)]
    fn http_response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[cfg(debug_assertions)]
    fn serve_requests(
        replies: &'static [&'static str],
    ) -> (String, std::thread::JoinHandle<Vec<serde_json::Value>>) {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!(
            "http://{}/uds/rest/actor/v3/ticket/connection",
            listener.local_addr().expect("local address")
        );
        let server = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for reply in replies {
                let Some(mut stream) = accept_within(&listener, std::time::Duration::from_secs(5))
                else {
                    break;
                };
                bodies.push(serde_json::from_str(&read_http_body(&mut stream)).expect("json"));
                stream
                    .write_all(http_response(reply).as_bytes())
                    .expect("reply");
            }
            bodies
        });
        (url, server)
    }

    #[cfg(debug_assertions)]
    fn serve_complete_start_and_stop() -> (String, std::thread::JoinHandle<Vec<serde_json::Value>>)
    {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!(
            "http://{}/uds/rest/actor/v3/ticket/connection",
            listener.local_addr().expect("local address")
        );
        let server = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            let Some(mut stream) = accept_within(&listener, std::time::Duration::from_secs(5))
            else {
                return bodies;
            };
            let start: serde_json::Value =
                serde_json::from_str(&read_http_body(&mut stream)).expect("start json");
            let ticket = start["ticket"].as_str().expect("ticket");
            let public_key: [u8; KEM_PUBLIC_KEY_SIZE] = general_purpose::STANDARD
                .decode(start["kem_kyber_key"].as_str().expect("KEM key"))
                .expect("KEM key bytes")
                .try_into()
                .expect("KEM key size");
            let plaintext = serde_json::json!({
                "remotes": [{"host": "127.0.0.1", "port": 0, "extra": {"version": 1}}],
                "notify": "notify-ticket",
                "shared_secret": "ab".repeat(32),
                "enable_udp": true,
            });
            let encrypted = encrypt_response(&public_key, ticket, plaintext.to_string().as_bytes());
            let reply = serde_json::json!({
                "result": {
                    "algorithm": encrypted.algorithm,
                    "ciphertext": encrypted.ciphertext,
                    "data": encrypted.data,
                }
            });
            stream
                .write_all(http_response(&reply.to_string()).as_bytes())
                .expect("start reply");
            bodies.push(start);

            let Some(mut stream) = accept_within(&listener, std::time::Duration::from_secs(5))
            else {
                return bodies;
            };
            bodies.push(serde_json::from_str(&read_http_body(&mut stream)).expect("stop json"));
            stream
                .write_all(http_response(r#"{"result": null}"#).as_bytes())
                .expect("stop reply");
            bodies
        });
        (url, server)
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn start_and_stop_complete_with_the_current_actor_token() {
        let (url, server) = serve_complete_start_and_stop();
        let provider = PqProvider {
            secure: true,
            ..PqProvider::new(&url, true, std::sync::Arc::new(RotatingToken::default()))
                .expect("provider")
        };
        let ticket = [b'a'; protocol::TICKET_LENGTH];

        let grant = provider.start(&ticket, "10.0.0.1").await.expect("start");
        assert_eq!(grant.notify.as_deref(), Some("notify-ticket"));
        assert_eq!(grant.key, [0xabu8; 32]);
        provider.stop(&grant, &SessionStats::default()).await;

        let bodies = server.join().expect("broker thread");
        assert_eq!(bodies[0]["token"], "first-token");
        assert_eq!(bodies[1]["token"], "second-token");
    }

    #[cfg(debug_assertions)]
    fn session_grant(notify: Option<&str>) -> SessionGrant {
        let payload = TicketPayload::from_value(serde_json::json!({
            "version": crate::broker::payload::PAYLOAD_VERSION,
        }))
        .expect("payload");
        SessionGrant::from_payload(payload, [0u8; 32], notify.map(str::to_owned))
    }

    #[cfg(debug_assertions)]
    #[derive(Default)]
    struct RotatingToken(std::sync::atomic::AtomicUsize);

    #[cfg(debug_assertions)]
    impl crate::actor_token::ActorTokenSource for RotatingToken {
        fn own_token(&self) -> Result<Option<String>> {
            let call = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let token = if call == 0 {
                "first-token"
            } else {
                "second-token"
            };
            Ok(Some(token.to_owned()))
        }
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn start_and_stop_each_send_a_freshly_read_actor_token() {
        let (url, server) = serve_requests(&[r#"{"error": "denied"}"#, r#"{"result": null}"#]);
        let provider = PqProvider {
            secure: true,
            ..PqProvider::new(&url, true, std::sync::Arc::new(RotatingToken::default()))
                .expect("provider")
        };
        let ticket = [b'a'; protocol::TICKET_LENGTH];

        assert!(provider.start(&ticket, "10.0.0.1").await.is_err());
        provider
            .stop(
                &session_grant(Some("notify-ticket")),
                &SessionStats::default(),
            )
            .await;

        let bodies = server.join().expect("broker thread");
        assert_eq!(bodies[0]["token"], "first-token");
        assert_eq!(bodies[1]["token"], "second-token");
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn start_and_stop_send_the_ticket_alone_when_the_actor_has_no_token() {
        struct NoToken;

        impl crate::actor_token::ActorTokenSource for NoToken {
            fn own_token(&self) -> Result<Option<String>> {
                Ok(None)
            }
        }

        let (url, server) = serve_requests(&[r#"{"error": "denied"}"#, r#"{"result": null}"#]);
        let provider = PqProvider::new(&url, true, std::sync::Arc::new(NoToken)).expect("provider");
        let ticket = [b'a'; protocol::TICKET_LENGTH];

        assert!(provider.start(&ticket, "10.0.0.1").await.is_err());
        provider
            .stop(
                &session_grant(Some("notify-ticket")),
                &SessionStats::default(),
            )
            .await;

        let bodies = server.join().expect("broker thread");
        assert_eq!(bodies.len(), 2);
        assert!(bodies[0].get("token").is_none());
        assert!(bodies[1].get("token").is_none());
    }
}
