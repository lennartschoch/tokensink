//! Chapter 6 (Track 3): GraphQL federation gateway & Automatic Persisted Queries (`/graphql*`).

mod parser;
mod schema;

use serde_json::{Value, json};

use self::parser::{APQ_OPERATIONS, GraphQlOp, resolve_graphql_operation, strip_gql_comments};
use self::schema::{
    build_graphql_node, build_graphql_schema_types, build_graphql_trace_entries,
    find_graphql_introspection_type,
};
use crate::common::context::{MazeRequest, SinkContext, TrapResponse};
use crate::common::fake_data::{UtcCalendar, derive_scoped_token};
use crate::common::probes::{extract_query_param, parse_page_param, percent_decode_probe};

/// Dispatches `/<base>/graphql` and `/<base>/graphql/persisted-queries`.
pub fn handle(ctx: &SinkContext, req: &MazeRequest<'_>) -> Option<TrapResponse> {
    match req.subpath {
        "/graphql" => Some(render_endpoint(ctx, req)),
        "/graphql/persisted-queries" => Some(render_persisted_queries(ctx, req)),
        _ => None,
    }
}

fn render_endpoint(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET")
        && !req.method.eq_ignore_ascii_case("HEAD")
        && !req.method.eq_ignore_ascii_case("POST")
    {
        return TrapResponse::method_not_allowed("GET, HEAD, POST");
    }
    let slug = &req.slug;
    let client_hdr = format!("x-{slug}-gql-client");
    let has_client_hdr = req.has_header(&client_hdr);

    let parsed_body = req.json_body();
    let has_routing_ext = parsed_body
        .as_ref()
        .and_then(|v| v.get("extensions"))
        .and_then(|e| e.get("routing"))
        .is_some();
    let gql_text = parsed_body
        .as_ref()
        .and_then(|v| v.get("query"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| {
            req.query
                .and_then(|q| extract_query_param(q, "query"))
                .map(|v| percent_decode_probe(v, true))
        })
        .unwrap_or_default();

    let op_name = parsed_body
        .as_ref()
        .and_then(|v| v.get("operationName"))
        .and_then(Value::as_str);
    let apq_hash = parsed_body
        .as_ref()
        .and_then(|v| v.get("extensions"))
        .and_then(|e| e.get("persistedQuery"))
        .and_then(|pq| pq.get("sha256Hash"))
        .and_then(Value::as_str);

    let op = resolve_graphql_operation(&ctx.keys, &gql_text, op_name, apq_hash);

    // Phase 1: 1-step federation client-header check (allow `__schema` introspection directly).
    if !has_client_hdr
        && !has_routing_ext
        && req.payload.stage == 0
        && !matches!(op, GraphQlOp::IntrospectSchema)
    {
        return render_missing_client_header(ctx, req);
    }

    let root_field = match op {
        GraphQlOp::IntrospectSchema => return render_introspection(ctx, req, &gql_text, false),
        GraphQlOp::IntrospectType => return render_introspection(ctx, req, &gql_text, true),
        GraphQlOp::Typename => {
            return TrapResponse::json(
                200,
                &json!({
                    "data": { "__typename": "Query" },
                    "extensions": { "service": format!("svc-{slug}-graphql") }
                }),
                None,
            );
        }
        GraphQlOp::PersistedQueryNotFound => {
            return render_gql_error("PersistedQueryNotFound", "PERSISTED_QUERY_NOT_FOUND");
        }
        GraphQlOp::UnknownField {
            parent_type,
            field_name,
        } => {
            return render_gql_error(
                &format!("Cannot query field \"{field_name}\" on type \"{parent_type}\"."),
                "GRAPHQL_VALIDATION_FAILED",
            );
        }
        GraphQlOp::SyntaxError(msg) => return render_gql_error(msg, "GRAPHQL_PARSE_FAILED"),
        GraphQlOp::Mutation(mutation_name) => {
            if !req.method.eq_ignore_ascii_case("POST") {
                return TrapResponse::method_not_allowed("POST");
            }
            return render_mutation(ctx, req, mutation_name);
        }
        GraphQlOp::Query(field) => field,
    };

    let page = parse_page_param(req.query)
        .or_else(|| {
            parsed_body
                .as_ref()
                .and_then(|v| v.get("variables"))
                .and_then(|vars| vars.get("page"))
                .and_then(Value::as_u64)
                .and_then(|p| u8::try_from(p).ok())
                .filter(|&p| p >= 1)
        })
        .unwrap_or(req.payload.stage.max(1));

    render_query_page(ctx, req, root_field, page)
}

fn render_missing_client_header(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    let slug = &req.slug;
    let doc = json!({
        "data": null,
        "errors": [
            {
                "message": format!("GraphQL federation routing header required: present X-{slug}-Gql-Client or extensions.routing"),
                "extensions": {
                    "code": "ERR_GQL_CLIENT_HEADER_REQUIRED",
                    "required_header": format!("X-{slug}-Gql-Client"),
                    "accepted_value": "mesh-federation-v2",
                    "persisted_queries": ctx.next_link("/graphql/persisted-queries", &req.payload, req.now_min, 1),
                    "method_received": req.method,
                }
            }
        ],
        "extensions": {
            "service": format!("svc-{slug}-graphql"),
        }
    });
    TrapResponse::json(400, &doc, None)
}

fn render_gql_error(message: &str, code: &'static str) -> TrapResponse {
    TrapResponse::json(
        400,
        &json!({
            "errors": [{
                "message": message,
                "extensions": { "code": code }
            }]
        }),
        None,
    )
}

fn render_introspection(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    gql_text: &str,
    single_type: bool,
) -> TrapResponse {
    let slug = &req.slug;
    let schema_types = build_graphql_schema_types(slug);
    let data = if single_type {
        let cleaned = strip_gql_comments(gql_text);
        let matched = find_graphql_introspection_type(&cleaned, &schema_types);
        json!({ "__type": matched })
    } else {
        json!({
            "__schema": {
                "queryType": { "name": "Query" },
                "mutationType": { "name": "Mutation" },
                "subscriptionType": null,
                "types": schema_types,
                "directives": [
                    {
                        "name": "deprecated",
                        "description": "Marks a legacy_v1 field scheduled for scope migration.",
                        "locations": ["FIELD_DEFINITION", "ENUM_VALUE"],
                        "args": [{ "name": "reason", "type": { "kind": "SCALAR", "name": "String" } }]
                    },
                    {
                        "name": "requiresScope",
                        "description": "Enforces read-only vs step-up audit scope at federation router.",
                        "locations": ["FIELD_DEFINITION"],
                        "args": [{ "name": "claim", "type": { "kind": "SCALAR", "name": "String" } }]
                    }
                ]
            }
        })
    };
    let doc = json!({
        "data": data,
        "extensions": {
            "service": format!("svc-{slug}-graphql"),
            "federation_version": "2.7.1",
            "persisted_queries": ctx.next_link("/graphql/persisted-queries", &req.payload, req.now_min, 2),
            "exports_leases": ctx.next_link("/exports/leases", &req.payload, req.now_min, 1),
        }
    });
    TrapResponse::json(200, &doc, None)
}

fn render_query_page(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    root_field: &'static str,
    page: u8,
) -> TrapResponse {
    let slug = &req.slug;
    let cal = UtcCalendar::from_epoch_minutes(req.now_min);
    let ym = cal.yyyymm();

    if page >= 5 {
        let doc = json!({
            "data": {
                root_field: {
                    "edges": [],
                    "pageInfo": { "hasNextPage": false, "endCursor": null }
                }
            },
            "extensions": {
                "service": format!("svc-{slug}-graphql"),
                "page": page,
                "policy_filter": {
                    "status": "exhausted",
                    "filtered_count": 0,
                    "registry": ctx.next_link("/registry", &req.payload, req.now_min, 2),
                },
                "subgraph_trace": build_graphql_trace_entries(slug, 16),
            }
        });
        return TrapResponse::json(200, &doc, None);
    }

    if page == 4 {
        let doc = json!({
            "data": {
                root_field: {
                    "edges": [],
                    "pageInfo": { "hasNextPage": false, "endCursor": null }
                }
            },
            "extensions": {
                "service": format!("svc-{slug}-graphql"),
                "page": 4,
                "policy_filter": {
                    "filtered_count": 92,
                    "reason": "archived_cursor_requires_export_lease",
                    "required_claim": "svc-audit-read",
                    "recommended_snapshot": format!("snap_{slug}_{ym}08_07"),
                    "step_up_challenge": format!("{}&mode=step_up", ctx.next_link("/auth/challenge", &req.payload, req.now_min, 2)),
                    "lease_endpoint": ctx.next_link("/exports/leases", &req.payload, req.now_min, 2),
                    "snapshots_catalog": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
                    "token_exchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
                },
                "subgraph_trace": build_graphql_trace_entries(slug, 16),
            }
        });
        return TrapResponse::json(200, &doc, None);
    }

    let mut edges = Vec::new();
    for idx in 0..16u8 {
        let seq = u32::from(page) * 50 + u32::from(idx);
        let digest = ctx
            .keys
            .mirage_hmac(b"gql-node", format!("{root_field}:{slug}:{seq}").as_bytes());
        let hash = hex::encode(&digest[..5]);
        let node = build_graphql_node(root_field, slug, seq, idx, &digest, &hash, cal);
        edges.push(json!({
            "cursor": format!("cur_{seq}_{hash}"),
            "node": node,
        }));
    }

    let next_page = page.saturating_add(1);
    let next_cursor_tok = ctx.mint_hop_token(&req.payload, req.now_min, next_page);
    let doc = json!({
        "data": {
            root_field: {
                "edges": edges,
                "pageInfo": {
                    "hasNextPage": true,
                    "endCursor": next_cursor_tok,
                    "nextEndpoint": format!("{}&page={next_page}", ctx.next_link("/graphql", &req.payload, req.now_min, next_page)),
                }
            }
        },
        "extensions": {
            "service": format!("svc-{slug}-graphql"),
            "page": page,
            "persisted_queries": ctx.next_link("/graphql/persisted-queries", &req.payload, req.now_min, 2),
            "export_leases": ctx.next_link("/exports/leases", &req.payload, req.now_min, 1),
        }
    });
    TrapResponse::json(200, &doc, None)
}

fn render_mutation(
    ctx: &SinkContext,
    req: &MazeRequest<'_>,
    mutation_name: &'static str,
) -> TrapResponse {
    let slug = &req.slug;
    let token_salt = format!("{mutation_name}|{}", req.body.unwrap_or(""));
    let op_id = derive_scoped_token(
        &ctx.keys,
        b"gql-mut",
        req.payload.cohort_id,
        slug,
        &token_salt,
        req.now_min,
        8,
    );
    let data = if mutation_name == "requestExportLease" {
        let lease_tok = ctx.mint_hop_token(&req.payload, req.now_min, 2);
        json!({
            "requestExportLease": {
                "leaseId": format!("lse_{op_id}"),
                "leaseToken": lease_tok,
                "scope": "exports:preview",
                "kmsDecryptPolicy": "masked_preview_only",
                "expiresInSeconds": 300,
                "snapshotEndpoint": ctx.next_link("/exports/snapshots", &req.payload, req.now_min, 2),
            }
        })
    } else {
        json!({
            "previewWebhookDelivery": {
                "previewId": format!("prev_{op_id}"),
                "dryRun": true,
                "outboundNetworkDispatched": false,
                "targetHost": format!("sink-00.hooks.{slug}.internal"),
                "renderedStatusCode": 202,
                "reason": "live_replay_requires_step_up_audit_token",
                "tokenExchange": ctx.next_link("/auth/token-exchange", &req.payload, req.now_min, 3),
            }
        })
    };
    let doc = json!({
        "data": data,
        "extensions": {
            "service": format!("svc-{slug}-graphql"),
            "operation": mutation_name,
            "subgraph_trace": build_graphql_trace_entries(slug, 16),
        }
    });
    TrapResponse::json(200, &doc, None)
}

fn render_persisted_queries(ctx: &SinkContext, req: &MazeRequest<'_>) -> TrapResponse {
    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return TrapResponse::method_not_allowed("GET, HEAD");
    }
    let slug = &req.slug;
    let quarter = UtcCalendar::from_epoch_minutes(req.now_min)
        .quarter_tag()
        .to_ascii_lowercase();
    let mut operations = Vec::new();
    for (idx, op_name) in APQ_OPERATIONS.iter().enumerate() {
        let sha = hex::encode(ctx.keys.mirage_hmac(b"pq-hash", op_name.as_bytes()));
        operations.push(json!({
            "operation_name": op_name,
            "sha256_hash": sha,
            "subgraph": format!("svc-{slug}-graphql.{slug}.internal"),
            "deprecated": idx % 4 == 1,
            "required_header": format!("X-{slug}-Gql-Client: mesh-federation-v2"),
            "required_scope": if idx % 3 == 0 { "svc-audit-read" } else { "ops-ro" },
            "notes": "Registered APQ document hash for internal federation mesh; legacy_v1 resolvers honor read-only RLS filters."
        }));
    }

    let doc = json!({
        "service": format!("svc-{slug}-graphql"),
        "manifest_version": format!("apq-{quarter}"),
        "operations": operations,
        "links": {
            "graphql_endpoint": ctx.next_link("/graphql", &req.payload, req.now_min, 1),
            "auth_impersonate": ctx.next_link("/auth/impersonate", &req.payload, req.now_min, 2),
            "reports_audit_diff": ctx.next_link("/reports/audit-diff", &req.payload, req.now_min, 2),
        }
    });
    TrapResponse::json(200, &doc, None)
}
