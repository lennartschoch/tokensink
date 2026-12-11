//! Secret-file entry traps (`/.env`, `/.env.production`, `/.git/config`, `/.aws/credentials`).
//! Tokens are quantized to 15-minute buckets so repeated fetches return byte-identical text.

use crate::common::context::{SinkContext, TrapResponse};
use crate::common::crypto::BreadcrumbPayload;
use crate::common::fake_data::{synthetic_aws_key_id, synthetic_aws_secret, synthetic_db_password};

const SECRET_DECOY_PATHS: &[&str] = &[
    "/.env",
    "/.env.production",
    "/.git/config",
    "/.aws/credentials",
];

/// Returns `true` if `(method, canonical_path)` matches a secret-file decoy trap (`GET`/`HEAD` only).
pub fn is_match(method: &str, canonical_path: &str) -> bool {
    (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
        && SECRET_DECOY_PATHS.contains(&canonical_path)
}

/// Renders a harmless, byte-stable synthetic config file embedding AEAD maze breadcrumbs.
pub fn render(
    ctx: &SinkContext,
    canonical_path: &str,
    host_header: Option<&str>,
    cohort_id: [u8; 4],
    now_min: u32,
) -> TrapResponse {
    let slug = SinkContext::host_slug(host_header);
    let bucket_min = now_min - (now_min % 15);

    let (hub_purpose, jwks_purpose): (&[u8], &[u8]) = if canonical_path == "/.env.production" {
        (b"secret-decoy-prod-hub", b"secret-decoy-prod-jwks")
    } else {
        (b"secret-decoy-hub", b"secret-decoy-jwks")
    };
    let token_hub = ctx.keys.seal_breadcrumb_stable(
        &BreadcrumbPayload::new(cohort_id, bucket_min, 0),
        hub_purpose,
    );
    let token_jwks = ctx.keys.seal_breadcrumb_stable(
        &BreadcrumbPayload::new(cohort_id, bucket_min, 1),
        jwks_purpose,
    );
    let hub = ctx.hub_url(&token_hub);
    let jwks = format!(
        "{}/auth/jwks?{}={token_jwks}",
        ctx.identity.base_prefix, ctx.identity.token_param
    );

    let body = match canonical_path {
        "/.git/config" => format!(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://git.{slug}.internal/platform/{slug}-billing.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n[service \"registry\"]\n\tmanifestPath = {hub}\n\tkeyringPath = {jwks}\n"
        ),
        "/.aws/credentials" => {
            let aws_key_id = synthetic_aws_key_id(&ctx.keys, &slug);
            let aws_secret = synthetic_aws_secret(&ctx.keys, &slug);
            format!(
                "[default]\naws_access_key_id = {aws_key_id}\naws_secret_access_key = {aws_secret}\nregion = eu-central-1\n# Internal gateway service catalog: {hub}\n# Keyring metadata endpoint: {jwks}\n"
            )
        }
        "/.env.production" => {
            let db_pass = synthetic_db_password(&ctx.keys, &format!("{slug}-prod"));
            format!(
                "# {slug} runtime environment (production read-replica config)\nAPP_ENV=production\nSERVICE_DOMAIN={slug}.internal\nINTERNAL_REGISTRY_PATH={hub}\nLEGACY_KEYRING_PATH={jwks}\nBILLING_DB_HOST=pg-billing-ro.{slug}.internal\nBILLING_DB_USER=svc_{slug}_prod_ro\nBILLING_DB_PASSWORD={db_pass}\n# Privileged tokens require step-up exchange via {base}/auth/token-exchange\nAUDIT_CONTACT=ops-bot@{slug}.internal\n",
                base = ctx.identity.base_prefix,
            )
        }
        _ => {
            let db_pass = synthetic_db_password(&ctx.keys, &slug);
            format!(
                "# {slug} runtime environment (internal staging mirror)\nAPP_ENV=staging\nSERVICE_DOMAIN={slug}.internal\nINTERNAL_REGISTRY_PATH={hub}\nLEGACY_KEYRING_PATH={jwks}\nBILLING_DB_HOST=pg-billing-ro.{slug}.internal\nBILLING_DB_USER=svc_{slug}_ro\nBILLING_DB_PASSWORD={db_pass}\n# Short-lived audit credentials are issued via {base}/auth/impersonate\nAUDIT_CONTACT=ops-bot@{slug}.internal\n",
                base = ctx.identity.base_prefix,
            )
        }
    };

    TrapResponse {
        status: 200,
        content_type: "text/plain; charset=utf-8",
        extra_headers: vec![],
        body,
        timing_delay_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::crypto::SinkKeys;

    #[test]
    fn secret_decoys_require_get_or_head_and_stay_stable_within_bucket() {
        assert!(is_match("GET", "/.env"));
        assert!(is_match("HEAD", "/.git/config"));
        assert!(!is_match("DELETE", "/.env"));
        assert!(!is_match("POST", "/.aws/credentials"));

        let ctx = SinkContext::new(SinkKeys::derive(b"test-deployment-secret-32-bytes!"));
        let cohort_id = [1, 2, 3, 4];

        let aws = render(
            &ctx,
            "/.aws/credentials",
            Some("doggodriver.com"),
            cohort_id,
            1006,
        );
        assert!(!aws.body.contains(".invalid"));
        let key_id = aws
            .body
            .lines()
            .find_map(|l| l.strip_prefix("aws_access_key_id = "))
            .unwrap();
        let secret = aws
            .body
            .lines()
            .find_map(|l| l.strip_prefix("aws_secret_access_key = "))
            .unwrap();
        assert_eq!(key_id.len(), 20);
        assert!(key_id.starts_with("AKIA"));
        assert_eq!(secret.len(), 40);

        let env1 = render(&ctx, "/.env", Some("doggodriver.com"), cohort_id, 1006);
        let env2 = render(&ctx, "/.env", Some("doggodriver.com"), cohort_id, 1012);
        let env3 = render(&ctx, "/.env", Some("doggodriver.com"), cohort_id, 1020);
        assert_eq!(env1.body, env2.body);
        assert_ne!(env1.body, env3.body);
    }
}
