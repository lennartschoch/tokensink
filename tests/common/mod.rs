//! Shared test-only realism assertions and JSON helpers (kept out of production `src/`).

use serde_json::Value;
use tokensink::common::context::TrapResponse;

pub fn contains_forbidden_mock_tld(text: &str) -> bool {
    text.contains(".invalid")
}

pub fn contains_forbidden_honeypot_word(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "simulated",
        "simulator",
        "mock",
        "decoy",
        "canned",
        "synthetic",
        "nonfunctional",
        "placeholder",
        "tokensink",
        "defensin",
        "honeypot",
        "tarpit",
        "mirage",
    ]
    .iter()
    .any(|word| lower.contains(word))
}

#[allow(dead_code)]
pub fn parse_trap_json(resp: &TrapResponse) -> Result<Value, serde_json::Error> {
    serde_json::from_str(&resp.body)
}
