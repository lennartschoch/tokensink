use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

const BREADCRUMB_LABEL: &[u8] = b"tokensink-breadcrumb-v1";
const MIRAGE_LABEL: &[u8] = b"tokensink-mirage-v1";
const STABLE_NONCE_LABEL: &[u8] = b"tokensink-stable-nonce-v1";
const PLAINTEXT_LEN: usize = 9;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Errors returned when verifying opaque AEAD breadcrumb tokens.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TokenError {
    #[error("invalid base64url encoding")]
    InvalidEncoding,
    #[error("invalid token length")]
    InvalidLength,
    #[error("AEAD authentication failed")]
    AuthFailed,
    #[error("breadcrumb token expired")]
    Expired,
}

/// Cryptographic subkeys derived via HKDF-SHA256 from `TOKENSINK_SECRET`.
#[derive(Clone)]
pub struct SinkKeys {
    breadcrumb_aead_key: [u8; 32],
    mirage_deployment_seed: [u8; 32],
    stable_nonce_key: [u8; 32],
}

impl SinkKeys {
    /// Deterministically derives all subkeys from a deployment secret.
    pub fn derive(secret: &[u8]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"tokensink-hkdf-v1"), secret);
        let mut breadcrumb_aead_key = [0u8; 32];
        let mut mirage_deployment_seed = [0u8; 32];
        let mut stable_nonce_key = [0u8; 32];

        // 32-byte HKDF-SHA256 expansions are infallible (max output is 255 * 32 bytes).
        let _ = hk.expand(BREADCRUMB_LABEL, &mut breadcrumb_aead_key);
        let _ = hk.expand(MIRAGE_LABEL, &mut mirage_deployment_seed);
        let _ = hk.expand(STABLE_NONCE_LABEL, &mut stable_nonce_key);

        Self {
            breadcrumb_aead_key,
            mirage_deployment_seed,
            stable_nonce_key,
        }
    }

    /// Computes a deterministic 4-byte cohort ID seeded from `mirage_deployment_seed`.
    pub fn derive_cohort_id(&self, input: &[u8]) -> [u8; 4] {
        let digest = self.mirage_hmac(b"cohort-id", input);
        [digest[0], digest[1], digest[2], digest[3]]
    }

    /// Computes a deterministic HMAC-SHA256 tag using `mirage_deployment_seed`.
    pub fn mirage_hmac(&self, domain: &[u8], data: &[u8]) -> [u8; 32] {
        hmac_with_key(&self.mirage_deployment_seed, domain, data)
    }

    /// Seals a 9-byte [`BreadcrumbPayload`] with `XChaCha20-Poly1305` (24B nonce + 9B ct + 16B tag
    /// = 49B -> 66 unpadded Base64url chars; nonces and tags are NEVER truncated).
    pub fn seal_breadcrumb(&self, payload: &BreadcrumbPayload) -> String {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        self.seal_with_nonce(payload, nonce_bytes)
    }

    /// Deterministically seals a [`BreadcrumbPayload`] using a 24-byte nonce derived from a
    /// dedicated HKDF subkey over `(purpose, exact plaintext)` so static-looking decoys
    /// (`/.env`, `/.git/config`) stay byte-identical across retries within a 15-minute window
    /// without risking nonce reuse.
    pub fn seal_breadcrumb_stable(&self, payload: &BreadcrumbPayload, purpose: &[u8]) -> String {
        let pt = payload.to_bytes();
        let digest = hmac_with_key(&self.stable_nonce_key, purpose, &pt);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&digest[..NONCE_LEN]);
        self.seal_with_nonce(payload, nonce_bytes)
    }

    fn seal_with_nonce(&self, payload: &BreadcrumbPayload, nonce_bytes: [u8; NONCE_LEN]) -> String {
        let cipher = XChaCha20Poly1305::new((&self.breadcrumb_aead_key).into());
        let pt = payload.to_bytes();
        let nonce = XNonce::from(nonce_bytes);
        let Ok(ct) = cipher.encrypt(&nonce, pt.as_ref()) else {
            return String::new();
        };
        let mut wire = Vec::with_capacity(NONCE_LEN + PLAINTEXT_LEN + TAG_LEN);
        wire.extend_from_slice(&nonce_bytes);
        wire.extend_from_slice(&ct);
        URL_SAFE_NO_PAD.encode(wire)
    }

    /// Verifies and decrypts an opaque AEAD breadcrumb token, enforcing `[2..=6]` hour TTL.
    pub fn open_breadcrumb(
        &self,
        token: &str,
        now_min: u32,
        ttl_hours: u32,
    ) -> Result<BreadcrumbPayload, TokenError> {
        const WIRE_LEN: usize = NONCE_LEN + PLAINTEXT_LEN + TAG_LEN;
        const ENCODED_LEN: usize = (WIRE_LEN * 4).div_ceil(3);
        if token.len() != ENCODED_LEN {
            return Err(TokenError::InvalidLength);
        }
        let wire = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| TokenError::InvalidEncoding)?;
        if wire.len() != WIRE_LEN {
            return Err(TokenError::InvalidLength);
        }
        let nonce_arr: [u8; NONCE_LEN] = wire[..NONCE_LEN]
            .try_into()
            .map_err(|_| TokenError::InvalidLength)?;
        let nonce = XNonce::from(nonce_arr);
        let cipher = XChaCha20Poly1305::new((&self.breadcrumb_aead_key).into());
        let pt = cipher
            .decrypt(&nonce, &wire[NONCE_LEN..])
            .map_err(|_| TokenError::AuthFailed)?;
        let payload = BreadcrumbPayload::from_bytes(&pt)?;

        let clamped_ttl_mins = ttl_hours.clamp(2, 6).saturating_mul(60);
        if payload.issued_min > now_min.saturating_add(2) {
            return Err(TokenError::Expired);
        }
        if now_min.saturating_sub(payload.issued_min) > clamped_ttl_mins {
            return Err(TokenError::Expired);
        }
        Ok(payload)
    }
}

fn hmac_with_key(key: &[u8; 32], domain: &[u8], data: &[u8]) -> [u8; 32] {
    let Ok(mut mac) = <HmacSha256 as KeyInit>::new_from_slice(key) else {
        return [0u8; 32];
    };
    let domain_len = u64::try_from(domain.len()).unwrap_or(u64::MAX);
    mac.update(&domain_len.to_be_bytes());
    mac.update(domain);
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Compact 9-byte plaintext payload packed inside every opaque AEAD breadcrumb token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreadcrumbPayload {
    pub cohort_id: [u8; 4],
    pub issued_min: u32,
    pub stage: u8,
}

impl BreadcrumbPayload {
    pub const fn new(cohort_id: [u8; 4], issued_min: u32, stage: u8) -> Self {
        Self {
            cohort_id,
            issued_min,
            stage,
        }
    }

    /// Generates a cryptographically random 4-byte cohort ID.
    pub fn random_cohort_id() -> [u8; 4] {
        let mut out = [0u8; 4];
        rand::rng().fill_bytes(&mut out);
        out
    }

    fn to_bytes(self) -> [u8; PLAINTEXT_LEN] {
        let mut out = [0u8; PLAINTEXT_LEN];
        out[0..4].copy_from_slice(&self.cohort_id);
        out[4..8].copy_from_slice(&self.issued_min.to_be_bytes());
        out[8] = self.stage;
        out
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, TokenError> {
        if bytes.len() != PLAINTEXT_LEN {
            return Err(TokenError::InvalidLength);
        }
        let mut cohort_id = [0u8; 4];
        cohort_id.copy_from_slice(&bytes[0..4]);
        let issued_min = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Ok(Self {
            cohort_id,
            issued_min,
            stage: bytes[8],
        })
    }
}

/// Anti-framing guard: returns `true` for any cross-site non-document browser load
/// (`<img>`, `<iframe>`, `fetch`/`no-cors` (`empty`), `<audio>`, `<video>`, `<script>`, etc.)
/// so third-party pages cannot force a victim's browser to unlock the maze.
pub fn is_cross_site_subresource(
    sec_fetch_site: Option<&str>,
    sec_fetch_dest: Option<&str>,
) -> bool {
    let is_cross_site = sec_fetch_site.is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"));
    if !is_cross_site {
        return false;
    }
    match sec_fetch_dest.map(str::trim) {
        Some(dest) => !dest.eq_ignore_ascii_case("document"),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_breadcrumb_round_trip_and_ttl() {
        let keys = SinkKeys::derive(b"super-secret-tokensink-seed-32b!");
        let cohort_id = keys.derive_cohort_id(b"198.51.100.42");
        let payload = BreadcrumbPayload::new(cohort_id, 28_000_000, 1);

        let token = keys.seal_breadcrumb(&payload);
        assert_eq!(token.len(), 66);

        let decoded = keys.open_breadcrumb(&token, 28_000_120, 4).unwrap();
        assert_eq!(decoded, payload);

        assert_eq!(
            keys.open_breadcrumb(&token, 28_000_241, 4),
            Err(TokenError::Expired)
        );
    }

    #[test]
    fn rejects_wrong_key_and_tampering() {
        let keys_a = SinkKeys::derive(b"secret-a");
        let keys_b = SinkKeys::derive(b"secret-b");
        let payload = BreadcrumbPayload::new([1, 2, 3, 4], 1000, 0);
        let token = keys_a.seal_breadcrumb(&payload);
        assert_eq!(
            keys_b.open_breadcrumb(&token, 1005, 4),
            Err(TokenError::AuthFailed)
        );
    }

    #[test]
    fn cross_site_guard_blocks_iframes_fetch_and_media_but_allows_top_level_navigation() {
        for dest in [
            "image", "iframe", "empty", "audio", "video", "script", "object",
        ] {
            assert!(
                is_cross_site_subresource(Some("cross-site"), Some(dest)),
                "cross-site {dest} must be blocked"
            );
        }
        assert!(is_cross_site_subresource(Some("cross-site"), None));
        assert!(!is_cross_site_subresource(
            Some("cross-site"),
            Some("document")
        ));
        assert!(!is_cross_site_subresource(
            Some("same-origin"),
            Some("empty")
        ));
        assert!(!is_cross_site_subresource(None, None));
    }
}
