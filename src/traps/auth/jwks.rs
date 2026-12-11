//! `GET /<base>/auth/jwks` — RFC 8037 Ed25519 JWKS with 32-byte unpadded base64url `x` (43 chars).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;

use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::UtcCalendar;

pub fn render(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let quarter = UtcCalendar::from_epoch_minutes(req.now_min).quarter_tag();
    let mut keys_arr = Vec::new();
    for idx in 0..12u8 {
        let tag = hex::encode(&ctx.keys.mirage_hmac(b"jwks-kid", &[idx])[..6]);
        let pub_b64 = URL_SAFE_NO_PAD.encode(ctx.keys.mirage_hmac(b"jwks-pub", &[idx]));
        keys_arr.push(json!({
            "kid": format!("{slug}-key-{idx:02}-{tag}"),
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "status": if idx < 2 { "active" } else { "deprecated_verify_only" },
            "x": pub_b64,
            "issuer": format!("https://auth.{slug}.internal"),
            "allowed_scopes": if idx == 1 { vec!["ops-ro", "billing-audit-ro"] } else { vec!["svc-health"] },
            "rotation_note": format!("Verify-only historical key retained during {quarter} rotation window; request challenge nonce prior to impersonate call.")
        }));
    }

    let doc = json!({
        "service": format!("svc-{slug}-auth"),
        "schema_version": "oauth-keyring-v2",
        "keys": keys_arr,
        "links": {
            "challenge": ctx.next_link("/auth/challenge", &req.payload, req.now_min, 1),
            "impersonate": ctx.next_link("/auth/impersonate", &req.payload, req.now_min, 1),
            "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 2),
        },
        "overrides": [
            {
                "active_impersonation_kid": format!("{slug}-key-01-{}", hex::encode(&ctx.keys.mirage_hmac(b"jwks-kid", &[1])[..6])),
                "required_epoch_header": format!("X-{slug}-Auth-Epoch: v2-legacy"),
            }
        ]
    });

    TrapResponse::json(200, &doc, None)
}
