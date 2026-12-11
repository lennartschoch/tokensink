//! Shared query-string, percent-decoding, and bounded identifier helpers.

use crate::common::context::FALLBACK_TOKEN_PARAMS;
use crate::common::path::percent_decode;

pub fn strip_token_params(query: &str, active_param: &str) -> String {
    query
        .split('&')
        .filter(|pair| {
            let key = pair.split_once('=').map_or(*pair, |(k, _)| k);
            key != active_param && !FALLBACK_TOKEN_PARAMS.contains(&key)
        })
        .collect::<Vec<_>>()
        .join("&")
}

pub fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        k.eq_ignore_ascii_case(key).then_some(v)
    })
}

pub fn percent_decode_probe(input: &str, plus_as_space: bool) -> String {
    percent_decode(input, false, plus_as_space).unwrap_or_default()
}

pub fn parse_page_param(query: Option<&str>) -> Option<u8> {
    extract_query_param(query?, "page")?
        .parse::<u8>()
        .ok()
        .filter(|&p| p >= 1)
}

/// Returns `true` if `word` appears in `haystack` bounded by non-identifier characters
/// (neither ASCII alphanumeric nor `_`).
pub fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(word) {
        let pos = start + rel;
        let end = pos + word.len();
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
        while start < bytes.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

/// Sanitizes an untrusted identifier/slug token to ASCII `[A-Za-z0-9_-]` capped at 48 chars.
pub fn sanitize_ident_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(48)
        .collect()
}
