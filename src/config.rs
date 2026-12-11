use std::fmt;
use std::io::Read;
use std::net::SocketAddr;
use std::str::FromStr;

use rand::Rng;
use thiserror::Error;

use crate::common::ip::IpNet;

const MAX_SECRET_FILE_BYTES: u64 = 4096;
const MAX_ROBOTS_BASE_BYTES: u64 = 16 * 1024;
const DEFAULT_ROBOTS_BASE: &str = "User-agent: *\nAllow: /\n";
pub const MAX_TARPIT_SLOTS: usize = 4096;
pub const MAX_TARPIT_PER_CIDR: usize = 64;

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Pretty,
    Json,
}

/// Configuration errors during CLI or environment parsing.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid listen address `{0}`")]
    InvalidListen(String),
    #[error("invalid trusted proxy CIDR `{0}`")]
    InvalidTrustedProxy(String),
    #[error("invalid base prefix `{0}` (must start with `/`, no trailing `/`, safe ASCII path)")]
    InvalidBasePrefix(String),
    #[error("invalid client IP header name `{0}`")]
    InvalidHeaderName(String),
    #[error("failed to read `{path}`: {reason}")]
    FileRead { path: String, reason: String },
    #[error("invalid integer for `{flag}`: `{value}`")]
    InvalidNumber { flag: String, value: String },
    #[error("invalid boolean for `{flag}`: `{value}`")]
    InvalidBool { flag: String, value: String },
    #[error("invalid log format `{0}` (expected `pretty` or `json`)")]
    InvalidLogFormat(String),
    #[error("unknown argument `{0}` (run with `--help`)")]
    UnknownArg(String),
    #[error("missing value for `{0}`")]
    MissingValue(String),
    #[error("empty value for `{0}`")]
    EmptyValue(String),
    #[error("help requested")]
    HelpRequested,
    #[error("version requested")]
    VersionRequested,
}

/// Runtime configuration for the standalone `tokensink` HTTP decoy server.
#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub secret: Vec<u8>,
    pub secret_ephemeral: bool,
    pub base_prefix: Option<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub client_ip_header: Option<String>,
    pub default_host: Option<String>,
    pub robots_base: String,
    pub token_ttl_hours: u32,
    pub open_maze: bool,
    pub max_connections: usize,
    pub tarpit_slots: usize,
    pub tarpit_per_cidr: usize,
    pub tarpit_max_ms: u64,
    pub max_body_bytes: usize,
    pub log_format: LogFormat,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field(
                "secret",
                &format!("<redacted ({} bytes)>", self.secret.len()),
            )
            .field("secret_ephemeral", &self.secret_ephemeral)
            .field("base_prefix", &self.base_prefix)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("client_ip_header", &self.client_ip_header)
            .field("default_host", &self.default_host)
            .field("robots_base_len", &self.robots_base.len())
            .field("token_ttl_hours", &self.token_ttl_hours)
            .field("open_maze", &self.open_maze)
            .field("max_connections", &self.max_connections)
            .field("tarpit_slots", &self.tarpit_slots)
            .field("tarpit_per_cidr", &self.tarpit_per_cidr)
            .field("tarpit_max_ms", &self.tarpit_max_ms)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("log_format", &self.log_format)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        let mut secret = vec![0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            secret,
            secret_ephemeral: true,
            base_prefix: None,
            trusted_proxies: Vec::new(),
            client_ip_header: None,
            default_host: None,
            robots_base: DEFAULT_ROBOTS_BASE.to_owned(),
            token_ttl_hours: 4,
            open_maze: false,
            max_connections: 512,
            tarpit_slots: 32,
            tarpit_per_cidr: 2,
            tarpit_max_ms: 4000,
            max_body_bytes: 32 * 1024,
            log_format: LogFormat::Pretty,
        }
    }
}

impl Config {
    /// Parses configuration from `TOKENSINK_*` environment variables, overridden by CLI flags.
    pub fn from_env_and_args<I, S>(args: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::from_lookup_and_args(|key| std::env::var(key).ok(), args)
    }

    /// Parses configuration using an injected environment lookup closure (for isolated unit tests).
    pub fn from_lookup_and_args<F, I, S>(env: F, args: I) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut cfg = Self::default();
        cfg.apply_env(&env)?;
        cfg.apply_args(args)?;
        Ok(cfg)
    }

    fn apply_env<F: Fn(&str) -> Option<String>>(&mut self, env: &F) -> Result<(), ConfigError> {
        const ENV_OPTIONS: &[(&str, ConfigOption, bool)] = &[
            ("TOKENSINK_LISTEN", ConfigOption::Listen, true),
            ("TOKENSINK_SECRET", ConfigOption::Secret, false),
            ("TOKENSINK_SECRET_FILE", ConfigOption::SecretFile, true),
            ("TOKENSINK_BASE_PREFIX", ConfigOption::BasePrefix, true),
            (
                "TOKENSINK_TRUSTED_PROXIES",
                ConfigOption::TrustedProxies,
                true,
            ),
            (
                "TOKENSINK_CLIENT_IP_HEADER",
                ConfigOption::ClientIpHeader,
                true,
            ),
            ("TOKENSINK_DEFAULT_HOST", ConfigOption::DefaultHost, true),
            ("TOKENSINK_ROBOTS_BASE", ConfigOption::RobotsBase, true),
            (
                "TOKENSINK_TOKEN_TTL_HOURS",
                ConfigOption::TokenTtlHours,
                true,
            ),
            ("TOKENSINK_OPEN_MAZE", ConfigOption::OpenMaze, true),
            (
                "TOKENSINK_MAX_CONNECTIONS",
                ConfigOption::MaxConnections,
                true,
            ),
            ("TOKENSINK_TARPIT_SLOTS", ConfigOption::TarpitSlots, true),
            (
                "TOKENSINK_TARPIT_PER_CIDR",
                ConfigOption::TarpitPerCidr,
                true,
            ),
            ("TOKENSINK_TARPIT_MAX_MS", ConfigOption::TarpitMaxMs, true),
            ("TOKENSINK_LOG_FORMAT", ConfigOption::LogFormat, true),
        ];

        for &(var, opt, trim) in ENV_OPTIONS {
            let val = if trim {
                non_empty_trimmed(env(var))
            } else {
                env(var).filter(|s| !s.is_empty())
            };
            if let Some(v) = val {
                self.set_option(opt, &v, var)?;
            }
        }
        Ok(())
    }

    fn apply_args<I, S>(&mut self, args: I) -> Result<(), ConfigError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut iter = args.into_iter().map(Into::into);
        // Skip binary name if present.
        let _ = iter.next();

        while let Some(arg) = iter.next() {
            let opt = match arg.as_str() {
                "-h" | "--help" => return Err(ConfigError::HelpRequested),
                "-V" | "--version" => return Err(ConfigError::VersionRequested),
                "--open-maze" => {
                    self.open_maze = true;
                    continue;
                }
                "--no-open-maze" => {
                    self.open_maze = false;
                    continue;
                }
                "--listen" => ConfigOption::Listen,
                "--secret" => ConfigOption::Secret,
                "--secret-file" => ConfigOption::SecretFile,
                "--base-prefix" => ConfigOption::BasePrefix,
                "--trusted-proxies" => ConfigOption::TrustedProxies,
                "--client-ip-header" => ConfigOption::ClientIpHeader,
                "--default-host" => ConfigOption::DefaultHost,
                "--robots-base" => ConfigOption::RobotsBase,
                "--token-ttl-hours" => ConfigOption::TokenTtlHours,
                "--max-connections" => ConfigOption::MaxConnections,
                "--tarpit-slots" => ConfigOption::TarpitSlots,
                "--tarpit-per-cidr" => ConfigOption::TarpitPerCidr,
                "--tarpit-max-ms" => ConfigOption::TarpitMaxMs,
                "--log-format" => ConfigOption::LogFormat,
                other => return Err(ConfigError::UnknownArg(other.to_owned())),
            };
            let v = next_val(&mut iter, &arg)?;
            self.set_option(opt, &v, &arg)?;
        }
        Ok(())
    }

    fn set_option(&mut self, opt: ConfigOption, raw: &str, label: &str) -> Result<(), ConfigError> {
        match opt {
            ConfigOption::Listen => {
                let trimmed = raw.trim();
                self.listen = trimmed
                    .parse()
                    .map_err(|_| ConfigError::InvalidListen(trimmed.to_owned()))?;
            }
            ConfigOption::Secret => {
                if raw.is_empty() {
                    return Err(ConfigError::EmptyValue(label.to_owned()));
                }
                self.secret = raw.as_bytes().to_vec();
                self.secret_ephemeral = false;
            }
            ConfigOption::SecretFile => {
                self.secret = read_secret_file(raw.trim())?;
                self.secret_ephemeral = false;
            }
            ConfigOption::BasePrefix => {
                self.base_prefix = Some(validate_base_prefix(raw)?);
            }
            ConfigOption::TrustedProxies => {
                self.trusted_proxies = parse_trusted_proxies(raw)?;
            }
            ConfigOption::ClientIpHeader => {
                self.client_ip_header = Some(validate_header_name(raw)?);
            }
            ConfigOption::DefaultHost => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(ConfigError::EmptyValue(label.to_owned()));
                }
                self.default_host = Some(trimmed.to_owned());
            }
            ConfigOption::RobotsBase => {
                self.robots_base = read_bounded_text_file(raw.trim(), MAX_ROBOTS_BASE_BYTES)?;
            }
            ConfigOption::TokenTtlHours => {
                self.token_ttl_hours = parse_num::<u32>(label, raw)?.clamp(2, 6);
            }
            ConfigOption::OpenMaze => {
                self.open_maze = parse_bool(label, raw)?;
            }
            ConfigOption::MaxConnections => {
                self.max_connections = parse_num::<usize>(label, raw)?.clamp(16, 65_535);
            }
            ConfigOption::TarpitSlots => {
                self.tarpit_slots = parse_num::<usize>(label, raw)?.clamp(1, MAX_TARPIT_SLOTS);
            }
            ConfigOption::TarpitPerCidr => {
                self.tarpit_per_cidr =
                    parse_num::<usize>(label, raw)?.clamp(1, MAX_TARPIT_PER_CIDR);
            }
            ConfigOption::TarpitMaxMs => {
                self.tarpit_max_ms = parse_num::<u64>(label, raw)?.clamp(100, 4000);
            }
            ConfigOption::LogFormat => {
                self.log_format = parse_log_format(raw)?;
            }
        }
        Ok(())
    }

    pub fn usage() -> &'static str {
        "tokensink — HTTP deception maze for autonomous AI scanners

USAGE:
    tokensink [OPTIONS]

OPTIONS:
    --listen <ADDR:PORT>          Bind address (env: TOKENSINK_LISTEN, default: 127.0.0.1:8080)
    --secret <STRING>             Deployment seed secret (prefer TOKENSINK_SECRET or --secret-file)
    --secret-file <PATH>          Read deployment seed secret from file (env: TOKENSINK_SECRET_FILE)
    --base-prefix <PATH>          Pin custom maze prefix, e.g. /_ops/v2 (env: TOKENSINK_BASE_PREFIX)
    --trusted-proxies <CIDRS>     Comma-separated reverse-proxy CIDRs for client IP headers
                                  (env: TOKENSINK_TRUSTED_PROXIES)
    --client-ip-header <NAME>     Single-IP header trusted from proxies, e.g. CF-Connecting-IP
                                  (env: TOKENSINK_CLIENT_IP_HEADER)
    --default-host <DOMAIN>       Fallback hostname slug when Host is an IP or missing
                                  (env: TOKENSINK_DEFAULT_HOST)
    --robots-base <PATH>          Optional base robots.txt file to merge trap Disallow lines into
                                  (env: TOKENSINK_ROBOTS_BASE)
    --token-ttl-hours <2..6>      AEAD breadcrumb token TTL in hours
                                  (env: TOKENSINK_TOKEN_TTL_HOURS, default: 4)
    --open-maze                   Allow direct access to maze routes without prior breadcrumb
                                  (env: TOKENSINK_OPEN_MAZE, default: false)
    --no-open-maze                Disable open maze (overrides TOKENSINK_OPEN_MAZE=true)
    --max-connections <16..65535> Max concurrent TCP connections (env: TOKENSINK_MAX_CONNECTIONS, default: 512)
    --tarpit-slots <1..4096>      Global concurrent SQL timing-probe tarpit slots
                                  (env: TOKENSINK_TARPIT_SLOTS, default: 32)
    --tarpit-per-cidr <1..64>     Max concurrent tarpit slots per client CIDR
                                  (env: TOKENSINK_TARPIT_PER_CIDR, default: 2)
    --tarpit-max-ms <100..4000>   Max tarpit delay in milliseconds
                                  (env: TOKENSINK_TARPIT_MAX_MS, default: 4000)
    --log-format <pretty|json>    Structured log format (env: TOKENSINK_LOG_FORMAT, default: pretty)
    -V, --version                 Show version information
    -h, --help                    Show this help message"
    }
}

#[derive(Clone, Copy)]
enum ConfigOption {
    Listen,
    Secret,
    SecretFile,
    BasePrefix,
    TrustedProxies,
    ClientIpHeader,
    DefaultHost,
    RobotsBase,
    TokenTtlHours,
    OpenMaze,
    MaxConnections,
    TarpitSlots,
    TarpitPerCidr,
    TarpitMaxMs,
    LogFormat,
}

fn non_empty_trimmed(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn next_val<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, ConfigError> {
    iter.next()
        .ok_or_else(|| ConfigError::MissingValue(flag.to_owned()))
}

fn read_secret_file(path: &str) -> Result<Vec<u8>, ConfigError> {
    let mut raw = read_bounded_bytes_file(path, MAX_SECRET_FILE_BYTES)?;
    while matches!(raw.last(), Some(b'\r' | b'\n')) {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(ConfigError::FileRead {
            path: path.to_owned(),
            reason: "secret file is empty".to_owned(),
        });
    }
    Ok(raw)
}

fn read_bounded_bytes_file(path: &str, max_bytes: u64) -> Result<Vec<u8>, ConfigError> {
    let file = std::fs::File::open(path).map_err(|e| ConfigError::FileRead {
        path: path.to_owned(),
        reason: e.to_string(),
    })?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ConfigError::FileRead {
            path: path.to_owned(),
            reason: e.to_string(),
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(ConfigError::FileRead {
            path: path.to_owned(),
            reason: format!("file exceeds {max_bytes} byte limit"),
        });
    }
    Ok(buf)
}

fn read_bounded_text_file(path: &str, max_bytes: u64) -> Result<String, ConfigError> {
    let buf = read_bounded_bytes_file(path, max_bytes)?;
    String::from_utf8(buf).map_err(|e| ConfigError::FileRead {
        path: path.to_owned(),
        reason: e.to_string(),
    })
}

pub(crate) fn validate_base_prefix(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'));
    if !trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || !(2..=48).contains(&trimmed.len())
        || !valid_chars
        || trimmed.contains("//")
        || trimmed.contains("..")
        || matches!(
            trimmed,
            "/healthz"
                | "/robots.txt"
                | "/api"
                | "/api/config"
                | "/server-status"
                | "/debug/vars"
                | "/actuator/env"
        )
    {
        return Err(ConfigError::InvalidBasePrefix(trimmed.to_owned()));
    }
    Ok(trimmed.to_owned())
}

fn validate_header_name(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || http::header::HeaderName::from_bytes(trimmed.as_bytes()).is_err()
    {
        return Err(ConfigError::InvalidHeaderName(trimmed.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn parse_trusted_proxies(csv: &str) -> Result<Vec<IpNet>, ConfigError> {
    let mut out = Vec::new();
    for part in csv.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let net: IpNet = trimmed
            .parse()
            .map_err(|_| ConfigError::InvalidTrustedProxy(trimmed.to_owned()))?;
        out.push(net);
    }
    Ok(out)
}

fn parse_num<T: FromStr>(flag: &str, v: &str) -> Result<T, ConfigError> {
    v.trim().parse().map_err(|_| ConfigError::InvalidNumber {
        flag: flag.to_owned(),
        value: v.to_owned(),
    })
}

fn parse_bool(flag: &str, v: &str) -> Result<bool, ConfigError> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(ConfigError::InvalidBool {
            flag: flag.to_owned(),
            value: v.to_owned(),
        }),
    }
}

fn parse_log_format(v: &str) -> Result<LogFormat, ConfigError> {
    match v.trim().to_ascii_lowercase().as_str() {
        "pretty" | "text" => Ok(LogFormat::Pretty),
        "json" => Ok(LogFormat::Json),
        _ => Err(ConfigError::InvalidLogFormat(v.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn defaults_to_loopback_and_redacts_secret_in_debug() {
        let cfg = Config::default();
        assert_eq!(cfg.listen, SocketAddr::from(([127, 0, 0, 1], 8080)));
        assert_eq!(cfg.max_connections, 512);
        assert!(cfg.secret_ephemeral);

        let mut custom = cfg;
        custom.secret = b"super-secret-value-never-log-me!".to_vec();
        let debug_str = format!("{custom:?}");
        assert!(!debug_str.contains("super-secret-value"));
        assert!(debug_str.contains("<redacted (32 bytes)>"));
    }

    #[test]
    fn parses_env_and_cli_overrides_cleanly() {
        let env: HashMap<&str, &str> = HashMap::from([
            ("TOKENSINK_LISTEN", "0.0.0.0:9000"),
            ("TOKENSINK_SECRET", "env-secret-32-bytes-long-value!!"),
            ("TOKENSINK_BASE_PREFIX", "/_custom/v9"),
            ("TOKENSINK_TRUSTED_PROXIES", "127.0.0.1/32, ::1/128"),
            ("TOKENSINK_CLIENT_IP_HEADER", "CF-Connecting-IP"),
            ("TOKENSINK_TOKEN_TTL_HOURS", "99"),
            ("TOKENSINK_MAX_CONNECTIONS", "200"),
            ("TOKENSINK_LOG_FORMAT", "json"),
        ]);
        let cfg = Config::from_lookup_and_args(
            |k| env.get(k).map(|v| (*v).to_owned()),
            ["tokensink", "--listen", "127.0.0.1:8081", "--open-maze"],
        )
        .unwrap();

        assert_eq!(cfg.listen, SocketAddr::from(([127, 0, 0, 1], 8081)));
        assert!(!cfg.secret_ephemeral);
        assert_eq!(cfg.base_prefix.as_deref(), Some("/_custom/v9"));
        assert_eq!(cfg.trusted_proxies.len(), 2);
        assert_eq!(cfg.client_ip_header.as_deref(), Some("cf-connecting-ip"));
        assert_eq!(cfg.token_ttl_hours, 6);
        assert_eq!(cfg.max_connections, 200);
        assert!(cfg.open_maze);
        assert_eq!(cfg.log_format, LogFormat::Json);
    }

    #[test]
    fn rejects_invalid_base_prefix_and_headers() {
        for bad in [
            "/",
            "no-slash",
            "/trailing/",
            "/healthz",
            "/server-status",
            "/debug/vars",
            "/actuator/env",
            "/api/config",
            "/a//b",
            "/a/../b",
        ] {
            assert!(
                validate_base_prefix(bad).is_err(),
                "expected invalid base prefix: {bad}"
            );
        }
        assert!(validate_header_name("bad header\r\n").is_err());
        assert!(validate_header_name("").is_err());
        assert_eq!(validate_header_name("X-Real-IP").unwrap(), "x-real-ip");
    }

    #[test]
    fn clamps_tarpit_limits_and_rejects_empty_cli_values() {
        let cfg = Config::from_lookup_and_args(
            |_| None,
            [
                "tokensink",
                "--tarpit-slots",
                "999999999999999999",
                "--tarpit-per-cidr",
                "9999",
            ],
        )
        .unwrap();
        assert_eq!(cfg.tarpit_slots, MAX_TARPIT_SLOTS);
        assert_eq!(cfg.tarpit_per_cidr, MAX_TARPIT_PER_CIDR);

        assert!(Config::from_lookup_and_args(|_| None, ["tokensink", "--secret", ""]).is_err());
        assert!(
            Config::from_lookup_and_args(|_| None, ["tokensink", "--default-host", "   "]).is_err()
        );
    }

    #[test]
    fn reads_bounded_secret_and_robots_files_and_handles_cli_errors() {
        let dir = std::env::temp_dir().join(format!("tokensink-cfg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let secret_path = dir.join("secret.txt");
        std::fs::write(&secret_path, "file-secret-32-bytes-long-value!\n").unwrap();

        let empty_secret_path = dir.join("empty.txt");
        std::fs::write(&empty_secret_path, "\n\r\n").unwrap();

        let big_secret_path = dir.join("big.txt");
        std::fs::write(&big_secret_path, vec![b'x'; 5000]).unwrap();

        let robots_path = dir.join("robots.txt");
        std::fs::write(&robots_path, "User-agent: *\nAllow: /docs\n").unwrap();

        let cfg = Config::from_lookup_and_args(
            |_| None,
            [
                "tokensink",
                "--secret-file",
                secret_path.to_str().unwrap(),
                "--robots-base",
                robots_path.to_str().unwrap(),
                "--tarpit-max-ms",
                "50",
                "--log-format",
                "text",
                "--default-host",
                "acme.example.com",
            ],
        )
        .unwrap();
        assert_eq!(cfg.secret, b"file-secret-32-bytes-long-value!");
        assert!(!cfg.secret_ephemeral);
        assert_eq!(cfg.robots_base, "User-agent: *\nAllow: /docs\n");
        assert_eq!(cfg.tarpit_max_ms, 100);
        assert_eq!(cfg.log_format, LogFormat::Pretty);
        assert_eq!(cfg.default_host.as_deref(), Some("acme.example.com"));

        assert!(
            Config::from_lookup_and_args(
                |_| None,
                [
                    "tokensink",
                    "--secret-file",
                    empty_secret_path.to_str().unwrap()
                ]
            )
            .is_err()
        );
        assert!(
            Config::from_lookup_and_args(
                |_| None,
                [
                    "tokensink",
                    "--secret-file",
                    big_secret_path.to_str().unwrap()
                ]
            )
            .is_err()
        );
        assert!(matches!(
            Config::from_lookup_and_args(|_| None, ["tokensink", "--help"]),
            Err(ConfigError::HelpRequested)
        ));
        assert!(matches!(
            Config::from_lookup_and_args(|_| None, ["tokensink", "--bogus"]),
            Err(ConfigError::UnknownArg(_))
        ));
        assert!(matches!(
            Config::from_lookup_and_args(|_| None, ["tokensink", "--listen"]),
            Err(ConfigError::MissingValue(_))
        ));
        assert!(matches!(
            Config::from_lookup_and_args(
                |k| (k == "TOKENSINK_OPEN_MAZE").then(|| "notabool".to_owned()),
                ["tokensink"]
            ),
            Err(ConfigError::InvalidBool { .. })
        ));
        assert!(matches!(
            Config::from_lookup_and_args(|_| None, ["tokensink", "--log-format", "xml"]),
            Err(ConfigError::InvalidLogFormat(_))
        ));
        assert!(Config::usage().contains("--listen"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn supports_version_flag_on_off_booleans_no_open_maze_and_binary_secret_file() {
        assert!(matches!(
            Config::from_lookup_and_args(|_| None, ["tokensink", "--version"]),
            Err(ConfigError::VersionRequested)
        ));
        assert!(matches!(
            Config::from_lookup_and_args(|_| None, ["tokensink", "-V"]),
            Err(ConfigError::VersionRequested)
        ));
        let on_cfg = Config::from_lookup_and_args(
            |k| (k == "TOKENSINK_OPEN_MAZE").then(|| "on".to_owned()),
            ["tokensink"],
        )
        .unwrap();
        assert!(on_cfg.open_maze);
        let override_off = Config::from_lookup_and_args(
            |k| (k == "TOKENSINK_OPEN_MAZE").then(|| "on".to_owned()),
            ["tokensink", "--no-open-maze"],
        )
        .unwrap();
        assert!(!override_off.open_maze);

        let dir = std::env::temp_dir().join(format!("tokensink-bin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin_secret_path = dir.join("secret.bin");
        std::fs::write(&bin_secret_path, [0xffu8, 0x00, 0xfe, 0xab, 0xcd, b'\n']).unwrap();
        let bin_cfg = Config::from_lookup_and_args(
            |_| None,
            [
                "tokensink",
                "--secret-file",
                bin_secret_path.to_str().unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(bin_cfg.secret, vec![0xffu8, 0x00, 0xfe, 0xab, 0xcd]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
