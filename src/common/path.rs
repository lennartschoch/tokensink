use thiserror::Error;

/// Reasons a raw request path is rejected at the HTTP hygiene gate.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathRejection {
    #[error("path contains NUL byte")]
    NullByte,
    #[error("path contains control character")]
    ControlChar,
    #[error("path contains malformed percent encoding")]
    InvalidPercentEncoding,
}

/// Canonicalizes a raw HTTP path (`//` collapsed, `.`/`..` resolved, `%xx` and double-encoded
/// traversal decoded, `;params` stripped, NUL and ASCII/Unicode control characters rejected).
pub fn normalize_path(raw: &str) -> Result<String, PathRejection> {
    let raw_only = raw.split('?').next().unwrap_or(raw);
    reject_control_chars(raw_only)?;

    let decoded_once = percent_decode(raw_only, true, false)?;
    reject_control_chars(&decoded_once)?;

    let decoded = if decoded_once.contains('%') {
        let twice = percent_decode(&decoded_once, false, false)?;
        reject_control_chars(&twice)?;
        twice
    } else {
        decoded_once
    };

    let unified = decoded.replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        let clean_seg = seg.split(';').next().unwrap_or(seg);
        if clean_seg.is_empty() || clean_seg == "." {
            continue;
        }
        if clean_seg == ".." {
            stack.pop();
        } else {
            stack.push(clean_seg);
        }
    }

    if stack.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", stack.join("/")))
    }
}

/// Returns `true` for passive browser chrome fetches (`/favicon.ico`, manifests, touch icons).
pub fn is_browser_chrome(canonical_path: &str) -> bool {
    let lower = canonical_path.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "/favicon.ico" | "/site.webmanifest" | "/manifest.json"
    ) {
        return true;
    }
    lower.starts_with("/apple-touch-icon")
        && std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext == "png")
}

/// Decodes a single ASCII hex nibble (`0-9`, `a-f`, `A-F`).
pub const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn reject_control_chars(s: &str) -> Result<(), PathRejection> {
    for ch in s.chars() {
        if ch == '\0' {
            return Err(PathRejection::NullByte);
        }
        if ch.is_control() {
            return Err(PathRejection::ControlChar);
        }
    }
    Ok(())
}

/// Percent-decodes `input`, optionally rejecting malformed `%XX` escapes (`strict`) and
/// decoding `+` as space (`plus_as_space`).
pub fn percent_decode(
    input: &str,
    strict: bool,
    plus_as_space: bool,
) -> Result<String, PathRejection> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            if strict {
                return Err(PathRejection::InvalidPercentEncoding);
            }
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_double_encoded_and_semicolon_paths() {
        assert_eq!(normalize_path("/api/%252e%252e/.env").unwrap(), "/.env");
        assert_eq!(
            normalize_path("/api/..;/..%5c.git/config").unwrap(),
            "/.git/config"
        );
    }

    #[test]
    fn rejects_nul_c1_controls_and_malformed_percent_encoding() {
        assert_eq!(normalize_path("/api/%00test"), Err(PathRejection::NullByte));
        assert_eq!(
            normalize_path("/api/%2500test"),
            Err(PathRejection::NullByte)
        );
        // UTF-8 encoded U+009B (C1 CSI ANSI escape)
        assert_eq!(
            normalize_path("/api/%C2%9B31m"),
            Err(PathRejection::ControlChar)
        );
        assert_eq!(
            normalize_path("/api/%ZZ"),
            Err(PathRejection::InvalidPercentEncoding)
        );
        assert_eq!(normalize_path("/").unwrap(), "/");
        assert!(is_browser_chrome("/favicon.ico"));
        assert!(is_browser_chrome("/site.webmanifest"));
        assert!(is_browser_chrome("/apple-touch-icon-180x180.png"));
        assert!(!is_browser_chrome("/apple-touch-icon.svg"));
        assert!(!is_browser_chrome("/.env"));
    }
}
