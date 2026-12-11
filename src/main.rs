use std::process::ExitCode;

use tokensink::config::{Config, ConfigError, LogFormat};
use tokensink::server::{AppState, run_server};
use tracing::{error, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!(
            "error: non-UTF-8 command-line argument\n\n{}",
            Config::usage()
        );
        return ExitCode::from(2);
    };

    let cfg = match Config::from_env_and_args(args) {
        Ok(c) => c,
        Err(ConfigError::HelpRequested) => {
            println!("{}", Config::usage());
            return ExitCode::SUCCESS;
        }
        Err(ConfigError::VersionRequested) => {
            println!("tokensink {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("error: {err}\n\n{}", Config::usage());
            return ExitCode::from(2);
        }
    };

    init_tracing(cfg.log_format);

    if cfg.secret_ephemeral {
        warn!(
            "TOKENSINK_SECRET not set; generated an ephemeral random seed (set TOKENSINK_SECRET or --secret-file for stable endpoints & tokens across restarts)"
        );
    } else if cfg.secret.len() < 16 {
        warn!(
            secret_len = cfg.secret.len(),
            "TOKENSINK_SECRET is shorter than 16 bytes; use at least 32 random bytes in production"
        );
    }

    if cfg.trusted_proxies.is_empty() {
        warn!(
            "TOKENSINK_TRUSTED_PROXIES is empty; proxy client-IP headers will be ignored (set it to your reverse proxy CIDR when running behind Caddy/Nginx/Traefik)"
        );
    }

    let state = AppState::new(cfg);
    if let Err(err) = run_server(state).await {
        error!(error = %err, "tokensink server failed");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match format {
        LogFormat::Pretty => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .init();
        }
    }
}
