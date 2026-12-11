//! Shared building blocks reused across all traps (crypto, IP/path hygiene, tarpit, fake data,
//! probe parsing, request/response context, and the `sqlparser`-backed PostgreSQL decoy engine).

pub mod context;
pub mod crypto;
pub mod fake_data;
pub mod ip;
pub mod path;
pub mod probes;
pub mod sql;
pub mod tarpit;
