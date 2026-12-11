use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use thiserror::Error;

/// Errors returned when parsing CIDR ranges for `--trusted-proxies`.
#[derive(Debug, Error)]
pub enum IpError {
    #[error("invalid CIDR syntax: {0}")]
    InvalidCidr(String),
    #[error("invalid prefix length {prefix} for IP address")]
    InvalidPrefix { prefix: u8 },
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into native `IpAddr::V4`.
pub const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Normalized client CIDR key: IPv4 `/32` or IPv6 `/64` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CidrKey {
    V4(Ipv4Addr),
    V6Prefix64([u8; 8]),
}

impl CidrKey {
    /// Builds a normalized `CidrKey` from an arbitrary `IpAddr` (canonicalizing `::ffff:0:0/96`).
    pub const fn from_ip(ip: IpAddr) -> Self {
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                let b = v6.octets();
                Self::V6Prefix64([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            }
        }
    }
}

impl fmt::Display for CidrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(v4) => write!(f, "{v4}/32"),
            Self::V6Prefix64(p) => {
                let v6 = Ipv6Addr::from([
                    p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], 0, 0, 0, 0, 0, 0, 0, 0,
                ]);
                write!(f, "{v6}/64")
            }
        }
    }
}

/// Arbitrary IPv4 or IPv6 CIDR subnet (used for `--trusted-proxies`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet(IpNetInner);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpNetInner {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpNet {
    /// Returns `true` if `ip` belongs to this CIDR range.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.0, canonicalize_ip(ip)) {
            (IpNetInner::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(v4) & mask) == network
            }
            (IpNetInner::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(v6) & mask) == network
            }
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = IpError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| IpError::InvalidCidr(trimmed.to_owned()))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| IpError::InvalidCidr(trimmed.to_owned()))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(IpError::InvalidPrefix { prefix });
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self(IpNetInner::V4 {
                    network: u32::from(v4) & mask,
                    prefix,
                }))
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| IpError::InvalidCidr(trimmed.to_owned()))?,
                    None => 128,
                };
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if !(96..=128).contains(&prefix) {
                        return Err(IpError::InvalidPrefix { prefix });
                    }
                    let v4_prefix = prefix - 96;
                    let mask = if v4_prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - v4_prefix)
                    };
                    return Ok(Self(IpNetInner::V4 {
                        network: u32::from(v4) & mask,
                        prefix: v4_prefix,
                    }));
                }
                if prefix > 128 {
                    return Err(IpError::InvalidPrefix { prefix });
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self(IpNetInner::V6 {
                    network: u128::from(v6) & mask,
                    prefix,
                }))
            }
        }
    }
}

/// Extracts the real client IP strictly when `peer_ip` matches one of `trusted_proxies`.
///
/// When `direct_header_vals` is `Some(vals)` (i.e. `--client-ip-header` is configured), this
/// **never** falls back to `X-Forwarded-For`: it requires exactly one valid IP header value and
/// fails closed to `peer_ip` if the header is missing, duplicated, or malformed.
///
/// Otherwise, `X-Forwarded-For` is traversed right-to-left and **stops closed** on the first
/// malformed token so untrusted leftmost values can never win if an intermediate entry is
/// malformed.
pub fn extract_client_ip_with_header(
    peer_ip: IpAddr,
    direct_header_vals: Option<&[&str]>,
    xff_headers: &[&str],
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let peer = canonicalize_ip(peer_ip);
    if !trusted_proxies.iter().any(|net| net.contains(peer)) {
        return peer;
    }

    if let Some(vals) = direct_header_vals {
        if vals.len() == 1
            && let Ok(ip) = vals[0].trim().parse::<IpAddr>()
        {
            return canonicalize_ip(ip);
        }
        return peer;
    }

    let mut raw_tokens: Vec<&str> = Vec::new();
    for hdr in xff_headers {
        if hdr.trim().is_empty() {
            continue;
        }
        for part in hdr.split(',') {
            raw_tokens.push(part.trim());
        }
    }

    let mut last_valid = peer;
    for token in raw_tokens.iter().rev() {
        let Ok(parsed) = token.parse::<IpAddr>() else {
            // Fail closed on malformed tokens rather than skipping into attacker-controlled entries.
            return last_valid;
        };
        let ip = canonicalize_ip(parsed);
        last_valid = ip;
        if !trusted_proxies.iter().any(|net| net.contains(ip)) {
            return ip;
        }
    }
    last_valid
}

#[cfg(test)]
fn extract_client_ip(peer_ip: IpAddr, xff_headers: &[&str], trusted_proxies: &[IpNet]) -> IpAddr {
    extract_client_ip_with_header(peer_ip, None, xff_headers, trusted_proxies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_rightmost_untrusted_ip_from_xff() {
        let trusted: Vec<IpNet> = vec![
            "127.0.0.1/32".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
        ];
        let peer: IpAddr = "10.0.0.5".parse().unwrap();

        let ip = extract_client_ip(peer, &["1.2.3.4, 198.51.100.7, 10.0.0.2"], &trusted);
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());

        let direct_peer: IpAddr = "203.0.113.9".parse().unwrap();
        let ip2 = extract_client_ip(direct_peer, &["198.51.100.7"], &trusted);
        assert_eq!(ip2, direct_peer);
    }

    #[test]
    fn stops_closed_on_malformed_xff_entry() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "10.0.0.5".parse().unwrap();

        // Malformed entry between spoofed leftmost IP and trusted proxy must NOT skip to 1.2.3.4.
        let ip = extract_client_ip(peer, &["1.2.3.4, bad-token, 10.0.0.2"], &trusted);
        assert_eq!(ip, "10.0.0.2".parse::<IpAddr>().unwrap());

        // Empty comma-separated segment must also stop closed rather than skipping to 1.2.3.4.
        let ip_empty = extract_client_ip(peer, &["1.2.3.4, , 10.0.0.2"], &trusted);
        assert_eq!(ip_empty, "10.0.0.2".parse::<IpAddr>().unwrap());

        // Leading empty XFF before proxy-appended untrusted client IP still returns client IP.
        let ip_lead = extract_client_ip(peer, &[", 198.51.100.7"], &trusted);
        assert_eq!(ip_lead, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn honors_direct_client_ip_header_only_from_trusted_proxy_and_fails_closed() {
        let trusted: Vec<IpNet> = vec!["127.0.0.1/32".parse().unwrap()];
        let trusted_peer: IpAddr = "127.0.0.1".parse().unwrap();
        let untrusted_peer: IpAddr = "203.0.113.9".parse().unwrap();

        assert_eq!(
            extract_client_ip_with_header(
                trusted_peer,
                Some(&["198.51.100.42"]),
                &["203.0.113.1"],
                &trusted
            ),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip_with_header(untrusted_peer, Some(&["198.51.100.42"]), &[], &trusted),
            untrusted_peer
        );
        // Missing, malformed, or duplicated direct header must fail closed to peer (never fall back to XFF).
        assert_eq!(
            extract_client_ip_with_header(trusted_peer, Some(&[]), &["203.0.113.1"], &trusted),
            trusted_peer
        );
        assert_eq!(
            extract_client_ip_with_header(
                trusted_peer,
                Some(&["not-an-ip"]),
                &["203.0.113.1"],
                &trusted
            ),
            trusted_peer
        );
        assert_eq!(
            extract_client_ip_with_header(
                trusted_peer,
                Some(&["198.51.100.1", "198.51.100.2"]),
                &["203.0.113.1"],
                &trusted
            ),
            trusted_peer
        );
    }

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6() {
        let mapped: IpAddr = "::ffff:198.51.100.42".parse().unwrap();
        let key = CidrKey::from_ip(mapped);
        assert_eq!(key.to_string(), "198.51.100.42/32");
    }

    #[test]
    fn parses_ipv6_cidrs_prefix64_keys_and_invalid_ranges() {
        let v6_net: IpNet = "2001:db8:abcd::/48".parse().unwrap();
        assert!(v6_net.contains("2001:db8:abcd:1234::9".parse().unwrap()));
        assert!(!v6_net.contains("2001:db8:abce::1".parse().unwrap()));
        assert!(!v6_net.contains("198.51.100.1".parse().unwrap()));

        let v6_single: IpNet = "::1".parse().unwrap();
        assert!(v6_single.contains("::1".parse().unwrap()));

        let any_v4: IpNet = "0.0.0.0/0".parse().unwrap();
        assert!(any_v4.contains("203.0.113.5".parse().unwrap()));
        let any_v6: IpNet = "::/0".parse().unwrap();
        assert!(any_v6.contains("2001:db8::1".parse().unwrap()));

        let key_v6 = CidrKey::from_ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap());
        assert_eq!(key_v6.to_string(), "2001:db8:1:2::/64");

        assert!("10.0.0.0/33".parse::<IpNet>().is_err());
        assert!("::1/129".parse::<IpNet>().is_err());
        assert!("not-a-cidr".parse::<IpNet>().is_err());

        // IPv4-mapped IPv6 CIDRs map `/96..=128` to IPv4 `/0..=32` and reject `< 96`.
        let mapped_host: IpNet = "::ffff:127.0.0.1/128".parse().unwrap();
        assert!(mapped_host.contains("127.0.0.1".parse().unwrap()));
        assert!(!mapped_host.contains("127.0.0.2".parse().unwrap()));
        let mapped_net: IpNet = "::ffff:10.0.0.0/104".parse().unwrap();
        assert!(mapped_net.contains("10.20.30.40".parse().unwrap()));
        assert!(!mapped_net.contains("11.0.0.1".parse().unwrap()));
        assert!("::ffff:10.0.0.0/24".parse::<IpNet>().is_err());

        // All-trusted XFF chain returns the leftmost trusted hop cleanly.
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let ip = extract_client_ip(
            "10.0.0.5".parse().unwrap(),
            &["10.0.0.1, 10.0.0.2"],
            &trusted,
        );
        assert_eq!(ip, "10.0.0.1".parse::<IpAddr>().unwrap());
    }
}
