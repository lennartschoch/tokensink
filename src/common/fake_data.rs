//! Deterministic synthetic credential, KMS envelope, customer email, scoped token, and UTC
//! calendar helpers. All outputs are strictly harmless, keyed by `SinkKeys`, and never contain
//! giveaway words.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::common::crypto::SinkKeys;

/// Derives a realistic 20-char synthetic AWS access key ID (`AKIA` + 16 RFC 4648 Base32 chars)
/// whose embedded 40-bit AWS account-ID bitfield encodes dummy account `123456789012`.
pub fn synthetic_aws_key_id(keys: &SinkKeys, slug: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const DUMMY_AWS_ACCOUNT_ID: u64 = 123_456_789_012;
    let digest = keys.mirage_hmac(b"aws-key-id", slug.as_bytes());
    let mut raw = [0u8; 10];
    // Pack bit 47 (1 -> modern AKIAR.. prefix), bits 46..7 = 40-bit dummy account ID, bits 6..0 = HMAC.
    let head48: u64 = (1u64 << 47) | (DUMMY_AWS_ACCOUNT_ID << 7) | u64::from(digest[5] & 0x7f);
    raw[..6].copy_from_slice(&head48.to_be_bytes()[2..8]);
    raw[6..10].copy_from_slice(&digest[6..10]);

    let mut out = String::with_capacity(20);
    out.push_str("AKIA");
    for offset in [0usize, 5] {
        let bits = (u64::from(raw[offset]) << 32)
            | (u64::from(raw[offset + 1]) << 24)
            | (u64::from(raw[offset + 2]) << 16)
            | (u64::from(raw[offset + 3]) << 8)
            | u64::from(raw[offset + 4]);
        for shift in [35, 30, 25, 20, 15, 10, 5, 0] {
            let idx = usize::try_from((bits >> shift) & 0x1f).unwrap_or(0);
            out.push(char::from(ALPHABET[idx]));
        }
    }
    out
}

/// Derives a realistic 40-char synthetic Base64-alphabet AWS secret access key.
pub fn synthetic_aws_secret(keys: &SinkKeys, slug: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let d1 = keys.mirage_hmac(b"aws-secret-1", slug.as_bytes());
    let d2 = keys.mirage_hmac(b"aws-secret-2", slug.as_bytes());
    let mut out = String::with_capacity(40);
    for &b in d1.iter().chain(&d2[..8]) {
        out.push(char::from(ALPHABET[usize::from(b) % ALPHABET.len()]));
    }
    out
}

/// Derives a realistic 24-char synthetic database password (no giveaway prose).
pub fn synthetic_db_password(keys: &SinkKeys, slug: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789_-";
    let digest = keys.mirage_hmac(b"db-pass", slug.as_bytes());
    let mut out = String::with_capacity(24);
    for &b in &digest[..24] {
        out.push(char::from(ALPHABET[usize::from(b) % ALPHABET.len()]));
    }
    out
}

/// Generates a valid, canonically padded Base64 AWS-KMS-style ciphertext blob (`AQICAH...`).
pub fn synthetic_kms_ciphertext(keys: &SinkKeys, scope: &str, seq: u32) -> String {
    let input = format!("{scope}:{seq}");
    let d1 = keys.mirage_hmac(b"kms-ct-1", input.as_bytes());
    let d2 = keys.mirage_hmac(b"kms-ct-2", input.as_bytes());
    // Bytes [0x01, 0x02, 0x02, 0x00, 0x70|lo] encode cleanly to Base64 prefix "AQICAH...".
    let mut raw = Vec::with_capacity(46);
    raw.extend_from_slice(&[0x01, 0x02, 0x02, 0x00, 0x70 | (d1[0] & 0x0f)]);
    raw.extend_from_slice(&d1[1..32]);
    raw.extend_from_slice(&d2[..10]);
    STANDARD.encode(raw)
}

/// Derives a deterministic RFC 4122 UUIDv4-formatted AWS KMS key ID (`8-4-4-4-12` lowercase hex).
pub fn synthetic_kms_key_uuid(keys: &SinkKeys, scope: &str, seq: u32) -> String {
    let input = format!("{scope}:{seq}");
    let mut b = [0u8; 16];
    let digest = keys.mirage_hmac(b"kms-key-uuid", input.as_bytes());
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Generates realistic customer billing emails (~85% external customer domains, ~15% internal).
pub fn realistic_customer_email(digest: &[u8; 32], slug: &str) -> String {
    const HANDLES: &[&str] = &[
        "ap",
        "billing",
        "finance",
        "accounts",
        "m.chen",
        "l.novak",
        "s.patel",
        "d.hoffmann",
        "k.okafor",
        "r.silva",
        "e.lindqvist",
        "t.watanabe",
    ];
    // Strictly RFC 2606 reserved example domains so autonomous scanners never probe third parties.
    const EXTERNAL_DOMAINS: &[&str] = &[
        "acme-logistics.example.com",
        "northstarfreight.example.net",
        "brightpaw-vet.example.org",
        "kestrel-supply.example.com",
        "veridian-ops.example.net",
        "cedarline.example.com",
        "harborpet.example.org",
        "blueoak-commerce.example.com",
        "pinecrest-retail.example.net",
        "solstice-labs.example.org",
        "meridianfleet.example.com",
        "silverpine-group.example.net",
    ];
    if digest[16].is_multiple_of(7) {
        let num = (digest[17] % 19) + 1;
        return format!("recon-{num:02}@{slug}.internal");
    }
    let handle = HANDLES[usize::from(digest[16]) % HANDLES.len()];
    let domain = EXTERNAL_DOMAINS[usize::from(digest[17]) % EXTERNAL_DOMAINS.len()];
    format!("{handle}@{domain}")
}

/// Derives a stateless, per-session/per-request hex token mixing cohort, host slug,
/// request salt (nonce/role/scope/idempotency key), and UTC minute bucket.
pub fn derive_scoped_token(
    keys: &SinkKeys,
    domain: &[u8],
    cohort_id: [u8; 4],
    slug: &str,
    salt: &str,
    now_min: u32,
    out_bytes: usize,
) -> String {
    let salt_hash = keys.mirage_hmac(b"token-salt", salt.as_bytes());
    let mut buf = Vec::with_capacity(4 + 1 + slug.len() + 1 + 32 + 4);
    buf.extend_from_slice(&cohort_id);
    buf.push(0);
    buf.extend_from_slice(slug.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&salt_hash);
    buf.extend_from_slice(&now_min.to_be_bytes());
    let digest = keys.mirage_hmac(domain, &buf);
    hex::encode(&digest[..out_bytes.min(digest.len())])
}

/// Decomposed UTC date/time computed from Unix epoch minutes (Howard Hinnant civil-from-days).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcCalendar {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    /// `0` = Sunday .. `6` = Saturday.
    pub weekday: u8,
}

impl UtcCalendar {
    pub fn from_epoch_minutes(epoch_min: u32) -> Self {
        let days = i64::from(epoch_min / 1440);
        let min_of_day = epoch_min % 1440;
        let hour = u8::try_from(min_of_day / 60).unwrap_or(0);
        let minute = u8::try_from(min_of_day % 60).unwrap_or(0);
        // 1970-01-01 was Thursday (index 4 where Sunday = 0).
        let weekday = u8::try_from((days + 4).rem_euclid(7)).unwrap_or(0);

        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = i32::try_from(y + i64::from(m <= 2)).unwrap_or(2026);
        let month = u8::try_from(m).unwrap_or(1);
        let day = u8::try_from(d).unwrap_or(1);

        Self {
            year,
            month,
            day,
            hour,
            minute,
            weekday,
        }
    }

    pub fn iso_date(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    pub fn pg_timestamp(self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:08+00",
            self.year, self.month, self.day, self.hour, self.minute
        )
    }

    pub fn apache_status_time(self) -> String {
        const DAYS: [&str; 7] = [
            "Sunday",
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
        ];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let wd = DAYS[usize::from(self.weekday) % 7];
        let mon = MONTHS[usize::from(self.month.saturating_sub(1)) % 12];
        format!(
            "{wd}, {:02}-{mon}-{:04} {:02}:{:02}:08 UTC",
            self.day, self.year, self.hour, self.minute
        )
    }

    pub fn yyyymm(self) -> String {
        format!("{:04}{:02}", self.year, self.month)
    }

    pub fn quarter_tag(self) -> String {
        let q = (self.month.saturating_sub(1) / 3) + 1;
        format!("{:04}-Q{q}", self.year)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kms_ciphertext_is_valid_canonical_base64() {
        let keys = SinkKeys::derive(b"test-secret-key-32-bytes-123456!");
        let ct = synthetic_kms_ciphertext(&keys, "snap_acme", 7);
        assert!(ct.starts_with("AQICAH"));
        let decoded = STANDARD
            .decode(&ct)
            .expect("must be valid canonical base64");
        assert_eq!(decoded.len(), 46);
        assert_eq!(STANDARD.encode(decoded), ct);
    }

    #[test]
    fn utc_calendar_formats_known_epoch_accurately() {
        // 2026-12-11 14:22 UTC = 1_797_000_000? Compute directly:
        // 2026-12-11 is 20798 days after 1970-01-01 (Friday).
        let cal = UtcCalendar::from_epoch_minutes(20_798 * 1440 + 14 * 60 + 22);
        assert_eq!(cal.iso_date(), "2026-12-11");
        assert_eq!(cal.pg_timestamp(), "2026-12-11 14:22:08+00");
        assert_eq!(cal.apache_status_time(), "Friday, 11-Dec-2026 14:22:08 UTC");
        assert_eq!(cal.quarter_tag(), "2026-Q4");
    }

    #[test]
    fn aws_key_id_encodes_dummy_account_123456789012() {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let keys = SinkKeys::derive(b"test-secret-key-32-bytes-123456!");
        for slug in ["acme", "app", "staging"] {
            let key = synthetic_aws_key_id(&keys, slug);
            assert_eq!(key.len(), 20);
            assert!(key.starts_with("AKIA"));
            let payload = &key.as_bytes()[4..];
            let mut decoded = [0u8; 10];
            for ci in 0..2 {
                let mut bits = 0u64;
                for &ch in &payload[ci * 8..(ci + 1) * 8] {
                    let val = ALPHABET.iter().position(|&c| c == ch).unwrap() as u64;
                    bits = (bits << 5) | val;
                }
                let out = &mut decoded[ci * 5..(ci + 1) * 5];
                out.copy_from_slice(&bits.to_be_bytes()[3..8]);
            }
            let z = u64::from_be_bytes([
                0, 0, decoded[0], decoded[1], decoded[2], decoded[3], decoded[4], decoded[5],
            ]);
            let account_id = (z & 0x7fff_ffff_ff80) >> 7;
            assert_eq!(account_id, 123_456_789_012);
        }
    }
}
