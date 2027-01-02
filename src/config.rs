//! Configuration loading and validation.
//!
//! Sources are merged with strict precedence:
//! **CLI flags > `RUSTY_CONDUIT_SWITCH_*` environment variables > `--config` TOML file > defaults**.
//!
//! CLI flags and environment variables are both handled by `clap` (each flag declares its
//! `env` fallback, and `clap` itself prefers the flag over the variable). The resulting
//! [`CliInput`] is layered over an optional [`FileConfig`] and the built-in defaults by
//! [`Config::merge`], and checked by [`Config::validate`].
//!
//! Besides the server settings, the TOML file carries the Auto Switch model: named upstream
//! `[profiles.*]` and the `[routing]` table (with optional `[routing.http]` /
//! `[routing.socks]` overrides). This module only parses and sanity-checks that model
//! (credential sources, profile references, self-loops); compiling rules into matchers is
//! the router's job.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::parser::ValueSource;
use clap::{ArgAction, ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::filter::{private_network_rules, FilterRule, HostFilter};
use crate::http::ErrorPageTemplate;
use crate::logging::{LogFormat, LogLevel};
use crate::net::KeepaliveSettings;
use crate::router::Router;
use rusty_conduit_engine::blocklist::{BlocklistError, BlocklistPolicy, MAX_LISTS};
use rusty_conduit_engine::cli_support::blocklists::BlocklistFiles;
use rusty_conduit_engine::cli_support::file::{
    merge_auth, merge_logging, merge_mitm, AuthCliValues, AuthConfigError, AuthSettings,
    FileValueError, LoggingCliValues, MitmCliValues,
};
use rusty_conduit_engine::cli_support::secrets::{
    check_secret_file_permissions, inline_secret_warning,
};
use rusty_conduit_engine::mitm::{MitmOptions, PassphraseError, UpstreamTlsVerification};
use rusty_conduit_engine::server::ServerOptions;

// E1b: the routing/profile model, the MITM CA source, and the routing-model errors
// now live in `rusty-conduit-engine` and are re-exported here so the CLI/TOML layer and the
// integration tests keep referring to them as `crate::config::...`. The switch keeps its own
// [`ConfigError`] (config-level checks) but maps the engine's `RoutingError` onto it 1:1 so the
// reported strings are unchanged.
pub use rusty_conduit_engine::mitm::CaSource;
pub use rusty_conduit_engine::routing::{
    HostLevels, Inbound, OneOrMany, PortSpec, ProfileConfig, ProfileType, RoutingConfig,
    RoutingError, RoutingInput, RoutingTableConfig, RuleConfig, Target,
};
// Engine defaults and built-in profile names, shared with the CLI/TOML layer.
pub use rusty_conduit_engine::routing::{DEFAULT_CONNECT_TIMEOUT, PROFILE_BLOCK, PROFILE_DIRECT};

/// Default bind address.
pub const DEFAULT_BIND: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Default HTTP/HTTPS proxy port.
pub const DEFAULT_HTTP_PORT: u16 = 3128;
/// Default SOCKS4/4a/5 proxy port.
pub const DEFAULT_SOCKS_PORT: u16 = 1080;
/// Default debounce window for config file change events.
pub const DEFAULT_WATCH_DEBOUNCE: Duration = Duration::from_millis(300);
/// Accepted `--watch-debounce` values: shorter ones reload on every write of a save, longer ones
/// look like a broken watcher.
pub const WATCH_DEBOUNCE_RANGE: RangeInclusive<Duration> =
    Duration::from_millis(10)..=Duration::from_secs(60);
/// Default cap on concurrent client connections (`0` = unlimited).
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
/// Default in-memory TTL for generated MITM leaf certificates.
pub const DEFAULT_MITM_CERT_TTL: Duration = Duration::from_secs(60 * 60);
/// Smallest accepted MITM leaf certificate TTL.
pub const MIN_MITM_CERT_TTL: Duration = Duration::from_secs(10);
/// Default cap on cached MITM leaf certificates (`0` = unlimited).
pub const DEFAULT_MITM_CERT_CACHE_MAX_ENTRIES: usize = 10_240;
/// Largest accepted TCP keepalive idle time / probe interval (Linux caps both at 32767s).
pub const MAX_TCP_KEEPALIVE_DURATION: Duration = Duration::from_secs(32_767);
/// Largest accepted TCP keepalive probe count (Linux caps `TCP_KEEPCNT` at 127).
pub const MAX_TCP_KEEPALIVE_RETRIES: u32 = 127;
/// Largest `--config` file accepted, in bytes (4 MiB).
const MAX_CONFIG_FILE_SIZE: usize = 4 * 1024 * 1024;
/// Largest `--mitm-ca-passphrase-file` or profile `password_file` accepted, in bytes (64 KiB).
const MAX_SECRET_FILE_SIZE: usize = 64 * 1024;

/// Errors raised while loading or validating configuration. Every variant is `FATAL` at
/// startup (and rejects the candidate configuration on hot-reload).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config file {path}: {message}")]
    ParseFile { path: PathBuf, message: String },
    #[error("invalid value for `{key}` in config file: {message}")]
    InvalidFileValue { key: &'static str, message: String },
    #[error("both http_port and socks_port are 0: at least one listener must be enabled")]
    NoListeners,
    #[error(
        "ambiguous MITM CA source: --mitm-ca-p12 cannot be combined with --mitm-ca-cert or --mitm-ca-key"
    )]
    AmbiguousCaSource,
    #[error("incomplete PEM MITM CA: --mitm-ca-cert and --mitm-ca-key must be provided together")]
    IncompletePemCa,
    #[error(
        "conflicting passphrase sources: use only one of --mitm-ca-passphrase and --mitm-ca-passphrase-file"
    )]
    ConflictingPassphrase,
    #[error("--mitm-cert-ttl must be at least 10s (got {})", humantime::format_duration(*.0))]
    CertTtlTooShort(Duration),
    #[error("invalid TCP keepalive setting: {0}")]
    InvalidKeepalive(String),
    #[error("invalid --mitm-insecure-host rule {rule:?}: {message}")]
    InvalidMitmInsecureHost { rule: String, message: String },
    #[error("invalid --mitm-bypass-host rule {rule:?}: {message}")]
    InvalidMitmBypassHost { rule: String, message: String },
    #[error("--block-list: {0}")]
    BlockLists(BlocklistError),
    #[error(transparent)]
    Auth(#[from] AuthConfigError),
    #[error("--connect-timeout must be greater than 0")]
    ZeroConnectTimeout,
    #[error("invalid profile `{profile}`: {message}")]
    InvalidProfile { profile: String, message: String },
    #[error(
        "ambiguous password source for profile `{profile}`: use only one of password, password_env, password_file"
    )]
    AmbiguousPassword { profile: String },
    #[error("profile `{profile}`: failed to resolve password: {message}")]
    ResolvePassword { profile: String, message: String },
    #[error("{location} references unknown profile `{target}`")]
    UnknownProfile { location: String, target: String },
    #[error("{location} has an empty failover chain")]
    EmptyTarget { location: String },
    #[error(
        "profile `{profile}` points to this server's own listener {listener} (self-loop); \
         refusing to start"
    )]
    SelfLoop { profile: String, listener: String },
    #[error("the `{0}` subcommand requires --config <PATH>")]
    MissingConfig(&'static str),
    #[error("invalid routing configuration: {0}")]
    Routing(#[from] rusty_conduit_engine::router::RouterError),
}

/// Map the engine's routing-model errors onto [`ConfigError`] with identical `Display` strings,
/// so delegating validation to `RoutingInput::validate()` reports exactly the same messages as
/// the switch's own checks did.
impl From<rusty_conduit_engine::routing::RoutingError> for ConfigError {
    fn from(err: rusty_conduit_engine::routing::RoutingError) -> Self {
        match err {
            rusty_conduit_engine::routing::RoutingError::InvalidProfile { profile, message } => {
                ConfigError::InvalidProfile { profile, message }
            }
            rusty_conduit_engine::routing::RoutingError::AmbiguousPassword { profile } => {
                ConfigError::AmbiguousPassword { profile }
            }
            rusty_conduit_engine::routing::RoutingError::ResolvePassword { profile, message } => {
                ConfigError::ResolvePassword { profile, message }
            }
            rusty_conduit_engine::routing::RoutingError::UnknownProfile { location, target } => {
                ConfigError::UnknownProfile { location, target }
            }
            rusty_conduit_engine::routing::RoutingError::EmptyTarget { location } => {
                ConfigError::EmptyTarget { location }
            }
            rusty_conduit_engine::routing::RoutingError::SelfLoop { profile, listener } => {
                ConfigError::SelfLoop { profile, listener }
            }
            rusty_conduit_engine::routing::RoutingError::Routing(source) => {
                ConfigError::Routing(source)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

/// Subcommands. Without one, the proxy server runs.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Validate the configuration file (profiles, routing, self-loops) and the files it names
    /// (upstream passwords, MITM CA, log paths), then exit 0/1
    Validate {
        /// Check the settings only; skip the files they name and password environment
        /// variables (for checking a config away from the host it runs on)
        #[arg(long)]
        settings_only: bool,
    },
    /// Dry-run the routing decision for a target and print it
    TestRoute {
        /// Inbound protocol to evaluate the routing table for
        #[arg(
            long,
            value_parser = PossibleValuesParser::new(["http", "socks"])
                .map(|s| s.parse::<Inbound>().expect("restricted to the possible values")),
            default_value_t = Inbound::Http
        )]
        inbound: Inbound,
        /// Target as HOST[:PORT] or a full URL
        #[allow(rustdoc::broken_intra_doc_links)] // --help text: the brackets are not a link
        #[arg(value_name = "HOST[:PORT] | URL")]
        target: String,
    },
    /// Convert an AirSwitch / ZeroOmega / SwitchyOmega .bak JSON backup into TOML
    ImportAirswitch {
        /// Path to the .bak JSON backup
        #[arg(value_name = "BAK_PATH")]
        bak_path: PathBuf,
        /// Output TOML path (default: stdout)
        #[arg(short = 'o', long = "output", value_name = "OUT.toml")]
        output: Option<PathBuf>,
        /// SwitchProfile to import as [routing]
        #[allow(rustdoc::broken_intra_doc_links)] // --help text: the brackets are not a link
        #[arg(long, value_name = "SWITCH_PROFILE_NAME")]
        profile: Option<String>,
        /// Overwrite the output file if it already exists
        #[arg(long)]
        force: bool,
    },
}

/// Version reported by `--version`: the release tag (without its leading `v`, pre-release
/// suffix included) when built with `CONDUIT_RELEASE_VERSION` set, else
/// `<CARGO_PKG_VERSION>-dev` for local and non-release builds.
pub fn app_version() -> &'static str {
    rusty_conduit_engine::app_version!()
}

rusty_conduit_engine::shared_cli_flags!(env_prefix = "RUSTY_CONDUIT_SWITCH_");

/// Raw command-line / environment input (`clap` derive with `env` fallbacks).
#[derive(Debug, Clone, Default, Parser)]
#[command(
    name = "rusty-conduit-switch",
    version = app_version(),
    about = "Lightweight HTTP/HTTPS and SOCKS4/4a/5 Auto Switch proxy server with optional HTTPS MITM inspection",
    long_about = "Lightweight HTTP/HTTPS and SOCKS4/4a/5 Auto Switch proxy server with optional HTTPS MITM inspection.\n\n\
                  Precedence: CLI flags > RUSTY_CONDUIT_SWITCH_* environment variables > --config TOML file > defaults.",
    after_help = concat!(
        "Website: ",
        env!("CARGO_PKG_HOMEPAGE"),
        "\nSource:  ",
        env!("CARGO_PKG_REPOSITORY")
    )
)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub config_flag: SharedConfigFlag,

    /// Watch --config for changes and hot-reload automatically
    #[arg(
        long,
        env = "RUSTY_CONDUIT_SWITCH_WATCH_CONFIG",
        action = ArgAction::SetTrue,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub watch_config: bool,

    /// Debounce window for config file change events, 10ms to 60s [default: 300ms]
    #[arg(
        long,
        value_name = "DURATION",
        env = "RUSTY_CONDUIT_SWITCH_WATCH_DEBOUNCE",
        value_parser = parse_watch_debounce
    )]
    pub watch_debounce: Option<Duration>,

    #[command(flatten)]
    pub listen: SharedListenFlags,

    #[command(flatten)]
    pub auth: SharedAuthFlags,

    /// Upstream TCP + proxy handshake timeout per attempt [default: 10s]
    #[arg(
        long,
        value_name = "DURATION",
        env = "RUSTY_CONDUIT_SWITCH_CONNECT_TIMEOUT",
        value_parser = humantime::parse_duration
    )]
    pub connect_timeout: Option<Duration>,

    #[command(flatten)]
    pub connection: SharedConnectionFlags,

    /// Start even when a --block-list file is missing or unusable; it blocks nothing until it can
    /// be read. Until every file has loaded, --allow stays an allowlist
    #[arg(
        long,
        env = "RUSTY_CONDUIT_SWITCH_ALLOW_MISSING_BLOCK_LIST",
        action = ArgAction::SetTrue,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub allow_missing_block_list: bool,

    /// Deprecated alias for --tcp-keepalive
    #[arg(
        long = "tcp-keepalive-idle",
        hide = true,
        env = "RUSTY_CONDUIT_SWITCH_TCP_KEEPALIVE_IDLE",
        value_parser = humantime::parse_duration
    )]
    pub tcp_keepalive_idle: Option<Duration>,

    #[command(flatten)]
    pub mitm_log: SharedMitmLogFlags,

    /// Deprecated alias for --mitm-cert-cache-max-entries
    #[arg(
        long = "mitm-cert-cache-max",
        hide = true,
        env = "RUSTY_CONDUIT_SWITCH_MITM_CERT_CACHE_MAX"
    )]
    pub mitm_cert_cache_max: Option<usize>,
}

/// Parsed CLI/env input plus the provenance details that `clap` alone does not expose.
#[derive(Debug, Clone, Default)]
pub struct CliInput {
    pub args: CliArgs,
    /// `--mitm-ca-passphrase` came from an actual command-line argument (not the env var).
    pub passphrase_from_cli: bool,
    /// `--auth-password` came from an actual command-line argument (not the env var).
    pub auth_password_from_cli: bool,
    /// `--socks-block-web` was explicitly provided (CLI or env).
    pub socks_block_web_explicit: bool,
    /// Resolved CLI/env value for `--socks-block-web` when `socks_block_web_explicit` is true.
    pub socks_block_web_value: bool,
    /// `--watch-config` was explicitly provided (CLI or env), so it overrides TOML.
    pub watch_config_explicit: bool,
    /// Deprecation notices produced by legacy CLI flags or environment variables.
    pub deprecated: Vec<String>,
}

impl CliInput {
    /// Parse the process arguments and environment; prints help/version or usage errors and exits.
    pub fn parse() -> Self {
        let matches = CliArgs::command().get_matches();
        Self::from_matches(&matches).unwrap_or_else(|e| e.exit())
    }

    /// Parse an explicit argument list (the environment is still consulted for `env` fallbacks).
    pub fn try_parse_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let matches = CliArgs::command().try_get_matches_from(args)?;
        Self::from_matches(&matches)
    }

    fn from_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        let mut args = CliArgs::from_arg_matches(matches)?;
        let mut deprecated = Vec::new();
        if let Some(legacy_src) = matches.value_source("tcp_keepalive_idle") {
            deprecated.push(
                "NOTICE: --tcp-keepalive-idle / RUSTY_CONDUIT_SWITCH_TCP_KEEPALIVE_IDLE is deprecated; use --tcp-keepalive / RUSTY_CONDUIT_SWITCH_TCP_KEEPALIVE"
                    .to_string(),
            );
            let primary_src = matches.value_source("tcp_keepalive");
            if primary_src.is_none()
                || (primary_src == Some(ValueSource::EnvVariable)
                    && legacy_src == ValueSource::CommandLine)
            {
                args.connection.tcp_keepalive = args.tcp_keepalive_idle;
            }
        }
        if let Some(legacy_src) = matches.value_source("mitm_cert_cache_max") {
            deprecated.push(
                "NOTICE: --mitm-cert-cache-max / RUSTY_CONDUIT_SWITCH_MITM_CERT_CACHE_MAX is deprecated; use --mitm-cert-cache-max-entries / RUSTY_CONDUIT_SWITCH_MITM_CERT_CACHE_MAX_ENTRIES"
                    .to_string(),
            );
            let primary_src = matches.value_source("mitm_cert_cache_max_entries");
            if primary_src.is_none()
                || (primary_src == Some(ValueSource::EnvVariable)
                    && legacy_src == ValueSource::CommandLine)
            {
                args.mitm_log.mitm_cert_cache_max_entries = args.mitm_cert_cache_max;
            }
        }
        let explicit = |id: &str| {
            matches!(
                matches.value_source(id),
                Some(ValueSource::CommandLine | ValueSource::EnvVariable)
            )
        };
        let socks_block_web_explicit = matches!(
            matches.value_source("socks_block_web"),
            Some(ValueSource::CommandLine | ValueSource::EnvVariable)
        );
        let socks_block_web_value = args.mitm_log.socks_block_web;
        Ok(Self {
            passphrase_from_cli: matches.value_source("mitm_ca_passphrase")
                == Some(ValueSource::CommandLine),
            auth_password_from_cli: matches.value_source("auth_password")
                == Some(ValueSource::CommandLine),
            socks_block_web_explicit,
            socks_block_web_value,
            watch_config_explicit: explicit("watch_config"),
            deprecated,
            args,
        })
    }
}

// ---------------------------------------------------------------------------
// TOML file layout
// ---------------------------------------------------------------------------

// The routing/profile model (`OneOrMany`, `Target`, `PortSpec`, `HostLevels`, `RuleConfig`,
// `RoutingTableConfig`, `RoutingConfig`, `ProfileType`, `ProfileConfig`) and the inbound
// family (`Inbound`) are defined in `rusty-conduit-engine` and re-exported at the top of this
// file, so the TOML structs below (`FileConfig` etc.) reference them unchanged.

/// Deprecated `[tcp_keepalive]` table; use the top-level keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileKeepaliveConfig {
    /// Human-readable duration such as `60s`; `"0s"` disables keepalive.
    pub idle: Option<String>,
    pub interval: Option<String>,
    pub retries: Option<u32>,
}

/// `tcp_keepalive`: a duration string (canonical) or the deprecated `[tcp_keepalive]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileKeepaliveField {
    Idle(String),
    Table(FileKeepaliveConfig),
}

impl<'de> Deserialize<'de> for FileKeepaliveField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        match toml::Value::deserialize(deserializer)? {
            toml::Value::String(s) => Ok(Self::Idle(s)),
            v @ toml::Value::Table(_) => v
                .try_into::<FileKeepaliveConfig>()
                .map(Self::Table)
                .map_err(D::Error::custom),
            other => Err(D::Error::custom(format!(
                "expected a duration string such as \"60s\", found {}",
                other.type_str()
            ))),
        }
    }
}

/// Deprecated `[filter]` table; use top-level `allow` / `block`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileFilterConfig {
    pub allow: Option<Vec<String>>,
    pub block: Option<Vec<String>>,
}

/// `[auth]`, `[mitm]`, and `[logging]` tables, shared with the other CLIs.
pub use rusty_conduit_engine::cli_support::file::{
    FileAuthConfig, FileLoggingConfig, FileMitmConfig,
};

/// Top-level TOML configuration file layout.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub bind: Option<IpAddr>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub watch_config: Option<bool>,
    pub watch_debounce: Option<String>,
    pub connect_timeout: Option<String>,
    pub max_connections: Option<usize>,
    /// Reject HTTP/HTTPS traffic over SOCKS4/4a/5 (works with or without MITM).
    pub socks_block_web: Option<bool>,
    /// HTML template file for proxy-generated HTTP error pages.
    pub error_page: Option<PathBuf>,
    pub tcp_keepalive: Option<FileKeepaliveField>,
    pub tcp_keepalive_interval: Option<String>,
    pub tcp_keepalive_retries: Option<u32>,
    pub allow: Option<Vec<String>>,
    pub block: Option<Vec<String>>,
    /// Blocklist files, used exactly as written.
    pub block_lists: Option<Vec<PathBuf>>,
    /// Start even when a file of `block_lists` cannot be used.
    pub allow_missing_block_list: Option<bool>,
    /// Block private, loopback, link-local, and CGNAT networks, like `block` rules.
    pub block_private: Option<bool>,
    /// Credentials that clients must present.
    pub auth: Option<FileAuthConfig>,
    #[serde(default)]
    pub filter: FileFilterConfig,
    #[serde(default)]
    pub mitm: FileMitmConfig,
    #[serde(default)]
    pub logging: FileLoggingConfig,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
}

/// Reads a regular file of at most `max_bytes` bytes. The buffer is wiped when dropped, because
/// every file read here can hold a secret.
fn read_bounded(path: &Path, max_bytes: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
    // Checked before opening, because opening a FIFO blocks, and again on the open handle in
    // case the path was swapped in between.
    if !fs::metadata(path)?.is_file() {
        return Err(not_regular());
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    // Allocated once: a buffer that grows leaves copies behind that are not wiped.
    let mut bytes = Zeroizing::new(Vec::with_capacity(max_bytes + 1));
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file is larger than {} KiB", max_bytes / 1024),
        ));
    }
    Ok(bytes)
}

/// `bytes` as text, with the error of [`fs::read_to_string`], which never shows the content.
fn utf8(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })
}

/// Reads a passphrase or password file of at most 64 KiB, without one trailing newline, as the
/// engine does. Errors never show the content.
fn read_secret_file(path: &Path) -> io::Result<String> {
    let bytes = read_bounded(path, MAX_SECRET_FILE_SIZE)?;
    let text = utf8(&bytes)?;
    let secret = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    Ok(secret.to_string())
}

/// Replace every profile's `password_file` in `input` with the password in it, because the
/// engine would read a file of any kind and size. Call it on an `input` that already compiled:
/// that rejects profiles with more than one password source.
pub(crate) fn resolve_password_files(input: &mut RoutingInput) -> Result<(), ConfigError> {
    for (name, profile) in &mut input.profiles {
        if let Some(path) = &profile.password_file {
            let password = read_secret_file(path).map_err(|e| ConfigError::ResolvePassword {
                profile: name.clone(),
                message: format!("password file {}: {e}", path.display()),
            })?;
            profile.password = Some(password);
            profile.password_file = None;
        }
    }
    Ok(())
}

impl FileConfig {
    /// Parse TOML text.
    pub fn from_toml_str(text: &str, path: &Path) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|e| ConfigError::ParseFile {
            path: path.to_path_buf(),
            message: e.to_string(),
        })
    }

    /// Read and parse a TOML file: a regular file of at most 4 MiB.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let read_error = |source| ConfigError::ReadFile {
            path: path.to_path_buf(),
            source,
        };
        let bytes = read_bounded(path, MAX_CONFIG_FILE_SIZE).map_err(read_error)?;
        Self::from_toml_str(utf8(&bytes).map_err(read_error)?, path)
    }

    /// Names of the settings that hold a secret in clear text in this file.
    fn inline_secrets(&self) -> Vec<String> {
        let auth_password = self.auth.as_ref().and_then(|a| a.password.as_ref());
        let mut out = Vec::new();
        if auth_password.is_some() {
            out.push("auth.password".to_string());
        }
        if self.mitm.ca_passphrase.is_some() {
            out.push("mitm.ca_passphrase".to_string());
        }
        let profiles = self.profiles.iter();
        out.extend(
            profiles
                .filter(|(_, p)| p.password.is_some())
                .map(|(name, _)| format!("profiles.{name}.password")),
        );
        out
    }
}

// ---------------------------------------------------------------------------
// Merged configuration
// ---------------------------------------------------------------------------

/// Fully merged configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub config_path: Option<PathBuf>,
    pub watch_config: bool,
    pub watch_debounce: Duration,
    pub bind: IpAddr,
    pub http_port: u16,
    pub socks_port: u16,
    /// Credentials that clients must present (off by default). `Debug` redacts the password.
    pub auth: AuthSettings,
    pub connect_timeout: Duration,
    /// Maximum concurrent client connections (`0` = unlimited).
    pub max_connections: usize,
    /// Idle time before TCP keepalive probes start (`0` = keepalive disabled).
    pub tcp_keepalive_idle: Duration,
    pub tcp_keepalive_interval: Duration,
    pub tcp_keepalive_retries: u32,
    /// Destination allowlist rules (exceptions when `block` or `block_lists` is set).
    pub allow: Vec<FilterRule>,
    /// Destination blocklist rules (combine with `allow` to carve out exceptions).
    pub block: Vec<FilterRule>,
    /// Blocklist files (`allow` rules are exceptions to them, never an allowlist).
    pub block_lists: Vec<PathBuf>,
    /// Start even when a file of `block_lists` cannot be used.
    pub allow_missing_block_list: bool,
    /// Block [`crate::filter::private_network_rules`] as well, as if they were in `block`.
    pub block_private: bool,
    pub mitm_ca_cert: Option<PathBuf>,
    pub mitm_ca_key: Option<PathBuf>,
    pub mitm_ca_p12: Option<PathBuf>,
    pub mitm_ca_passphrase: Option<String>,
    pub mitm_ca_passphrase_file: Option<PathBuf>,
    pub mitm_cert_ttl: Duration,
    /// Maximum cached MITM leaf certificates (`0` = unlimited).
    pub mitm_cert_cache_max: usize,
    /// Upstream TLS verification is skipped for MITM targets matching these rules
    /// (`FilterRule` syntax; checked by [`Config::validate`]).
    pub mitm_insecure_hosts: Vec<String>,
    /// MITM is never applied to targets matching these rules: they are tunneled opaquely
    /// (`FilterRule` syntax; checked by [`Config::validate`]).
    pub mitm_bypass_hosts: Vec<String>,
    /// Blind trust: upstream TLS verification is skipped for every MITM target.
    pub mitm_insecure: bool,
    pub socks_block_web: bool,
    /// HTML template for proxy-generated HTTP errors (`None` = built-in page); loaded by
    /// [`Config::error_page_template`].
    pub error_page: Option<PathBuf>,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
    pub http_access_log: Option<PathBuf>,
    pub socks_log: Option<PathBuf>,
    /// Declared upstream profiles (built-ins are added by [`Config::profiles_with_builtins`]).
    pub profiles: BTreeMap<String, ProfileConfig>,
    pub routing: RoutingConfig,
    /// The passphrase was supplied as a CLI argument (triggers an `INFO` notice).
    pub passphrase_from_cli: bool,
    /// The inbound password was supplied as a CLI argument (triggers a warning).
    pub auth_password_from_cli: bool,
    /// Settings that hold a secret in clear text in the config file (names only).
    pub file_secrets: Vec<String>,
    /// Deprecation notices triggered by legacy flags or env vars.
    pub deprecations: Vec<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("config_path", &self.config_path)
            .field("watch_config", &self.watch_config)
            .field("watch_debounce", &self.watch_debounce)
            .field("bind", &self.bind)
            .field("http_port", &self.http_port)
            .field("socks_port", &self.socks_port)
            .field("auth", &self.auth)
            .field("connect_timeout", &self.connect_timeout)
            .field("max_connections", &self.max_connections)
            .field("tcp_keepalive_idle", &self.tcp_keepalive_idle)
            .field("tcp_keepalive_interval", &self.tcp_keepalive_interval)
            .field("tcp_keepalive_retries", &self.tcp_keepalive_retries)
            .field("allow", &self.allow)
            .field("block", &self.block)
            .field("block_lists", &self.block_lists)
            .field("allow_missing_block_list", &self.allow_missing_block_list)
            .field("block_private", &self.block_private)
            .field("mitm_ca_cert", &self.mitm_ca_cert)
            .field("mitm_ca_key", &self.mitm_ca_key)
            .field("mitm_ca_p12", &self.mitm_ca_p12)
            .field(
                "mitm_ca_passphrase",
                &self.mitm_ca_passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("mitm_ca_passphrase_file", &self.mitm_ca_passphrase_file)
            .field("mitm_cert_ttl", &self.mitm_cert_ttl)
            .field("mitm_cert_cache_max", &self.mitm_cert_cache_max)
            .field("mitm_insecure_hosts", &self.mitm_insecure_hosts)
            .field("mitm_bypass_hosts", &self.mitm_bypass_hosts)
            .field("mitm_insecure", &self.mitm_insecure)
            .field("socks_block_web", &self.socks_block_web)
            .field("error_page", &self.error_page)
            .field("log_level", &self.log_level)
            .field("log_format", &self.log_format)
            .field("http_access_log", &self.http_access_log)
            .field("socks_log", &self.socks_log)
            .field("profiles", &self.profiles)
            .field("routing", &self.routing)
            .field("passphrase_from_cli", &self.passphrase_from_cli)
            .field("auth_password_from_cli", &self.auth_password_from_cli)
            .field("file_secrets", &self.file_secrets)
            .field("deprecations", &self.deprecations)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_path: None,
            watch_config: false,
            watch_debounce: DEFAULT_WATCH_DEBOUNCE,
            bind: DEFAULT_BIND,
            http_port: DEFAULT_HTTP_PORT,
            socks_port: DEFAULT_SOCKS_PORT,
            auth: AuthSettings::default(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            tcp_keepalive_idle: KeepaliveSettings::DEFAULT.idle,
            tcp_keepalive_interval: KeepaliveSettings::DEFAULT.interval,
            tcp_keepalive_retries: KeepaliveSettings::DEFAULT.retries,
            allow: Vec::new(),
            block: Vec::new(),
            block_lists: Vec::new(),
            allow_missing_block_list: false,
            block_private: false,
            mitm_ca_cert: None,
            mitm_ca_key: None,
            mitm_ca_p12: None,
            mitm_ca_passphrase: None,
            mitm_ca_passphrase_file: None,
            mitm_cert_ttl: DEFAULT_MITM_CERT_TTL,
            mitm_cert_cache_max: DEFAULT_MITM_CERT_CACHE_MAX_ENTRIES,
            mitm_insecure_hosts: Vec::new(),
            mitm_bypass_hosts: Vec::new(),
            mitm_insecure: false,
            socks_block_web: false,
            error_page: None,
            log_level: LogLevel::Info,
            log_format: LogFormat::Text,
            http_access_log: None,
            socks_log: None,
            profiles: BTreeMap::new(),
            routing: RoutingConfig::default(),
            passphrase_from_cli: false,
            auth_password_from_cli: false,
            file_secrets: Vec::new(),
            deprecations: Vec::new(),
        }
    }
}

impl Config {
    /// Load the TOML file named by `--config` (if any) and merge it under the CLI/env input.
    /// Does not validate; call [`Config::validate`] afterwards.
    pub fn from_cli(cli: CliInput) -> Result<Self, ConfigError> {
        let file = match &cli.args.config_flag.config {
            Some(path) => Some(FileConfig::load(path)?),
            None => None,
        };
        Self::merge(cli, file)
    }

    /// Merge CLI/env input over an optional file config over defaults. Does not validate.
    pub fn merge(cli: CliInput, file: Option<FileConfig>) -> Result<Self, ConfigError> {
        let file = file.unwrap_or_default();
        let d = Config::default();
        let a = cli.args;
        let file_secrets = file.inline_secrets();

        // File errors are reported in the former order: `mitm.cert_ttl`, the keepalive keys,
        // `connect_timeout`, `watch_debounce`, then `logging.level` / `logging.format`.
        let file_value = |e: FileValueError| ConfigError::InvalidFileValue {
            key: e.key,
            message: e.message,
        };
        let mitm = merge_mitm(
            {
                let mut mitm_cli_values = MitmCliValues::default();
                mitm_cli_values.ca_cert = a.mitm_log.mitm_ca_cert;
                mitm_cli_values.ca_key = a.mitm_log.mitm_ca_key;
                mitm_cli_values.ca_p12 = a.mitm_log.mitm_ca_p12;
                mitm_cli_values.ca_passphrase = a.mitm_log.mitm_ca_passphrase;
                mitm_cli_values.ca_passphrase_file = a.mitm_log.mitm_ca_passphrase_file;
                mitm_cli_values.cert_ttl = a.mitm_log.mitm_cert_ttl;
                mitm_cli_values.cert_cache_max_entries = a.mitm_log.mitm_cert_cache_max_entries;
                mitm_cli_values.insecure_hosts = a.mitm_log.mitm_insecure_host;
                mitm_cli_values.bypass_hosts = a.mitm_log.mitm_bypass_host;
                mitm_cli_values.insecure = a.mitm_log.mitm_insecure;
                mitm_cli_values
            },
            Some(file.mitm),
        )
        .map_err(file_value)?;
        let (file_idle, table_interval, table_retries, used_keepalive_table) =
            match file.tcp_keepalive {
                Some(FileKeepaliveField::Idle(s)) => {
                    (file_duration("tcp_keepalive", Some(&s))?, None, None, false)
                }
                Some(FileKeepaliveField::Table(t)) => (
                    file_duration("tcp_keepalive.idle", t.idle.as_deref())?,
                    t.interval,
                    t.retries,
                    true,
                ),
                None => (None, None, None, false),
            };
        let file_interval = match file.tcp_keepalive_interval.as_deref() {
            Some(s) => file_duration("tcp_keepalive_interval", Some(s))?,
            None => file_duration("tcp_keepalive.interval", table_interval.as_deref())?,
        };
        let file_retries = file.tcp_keepalive_retries.or(table_retries);
        let file_connect = file_duration("connect_timeout", file.connect_timeout.as_deref())?;
        let file_debounce = file
            .watch_debounce
            .as_deref()
            .map(parse_watch_debounce)
            .transpose()
            .map_err(|message| ConfigError::InvalidFileValue {
                key: "watch_debounce",
                message,
            })?;
        let logging = merge_logging(
            {
                let mut logging_cli_values = LoggingCliValues::default();
                logging_cli_values.level = a.mitm_log.log_level;
                logging_cli_values.format = a.mitm_log.log_format;
                logging_cli_values.http_access_log = a.mitm_log.http_access_log;
                logging_cli_values.socks_log = a.mitm_log.socks_log;
                logging_cli_values
            },
            Some(file.logging),
        )
        .map_err(file_value)?;

        let socks_block_web = if cli.socks_block_web_explicit {
            cli.socks_block_web_value
        } else {
            file.socks_block_web.unwrap_or(d.socks_block_web)
        };
        let watch_config = if cli.watch_config_explicit {
            a.watch_config
        } else {
            file.watch_config.unwrap_or(d.watch_config)
        };
        let used_filter_table = file.filter.allow.is_some() || file.filter.block.is_some();
        let file_allow = match file.allow {
            Some(v) => file_filter_rules("allow", Some(v))?,
            None => file_filter_rules("filter.allow", file.filter.allow)?,
        };
        let file_block = match file.block {
            Some(v) => file_filter_rules("block", Some(v))?,
            None => file_filter_rules("filter.block", file.filter.block)?,
        };
        let allow = if a.connection.allow.is_empty() {
            file_allow
        } else {
            a.connection.allow
        };
        let block = if a.connection.block.is_empty() {
            file_block
        } else {
            a.connection.block
        };
        let block_lists = if a.connection.block_list.is_empty() {
            file.block_lists.unwrap_or_default()
        } else {
            a.connection.block_list
        };
        let mut deprecations = cli.deprecated;
        if used_keepalive_table {
            deprecations.push(
                "NOTICE: TOML [tcp_keepalive] table is deprecated; use top-level tcp_keepalive, tcp_keepalive_interval, tcp_keepalive_retries"
                    .to_string(),
            );
        }
        if used_filter_table {
            deprecations.push(
                "NOTICE: TOML [filter] table is deprecated; use top-level allow and block"
                    .to_string(),
            );
        }
        deprecations.extend(mitm.notices);
        let mut auth_cli_values = AuthCliValues::default();
        auth_cli_values.username = a.auth.auth_user;
        auth_cli_values.password = a.auth.auth_password;
        auth_cli_values.password_file = a.auth.auth_password_file;
        let auth = merge_auth(auth_cli_values, file.auth)?;

        Ok(Config {
            config_path: a.config_flag.config,
            watch_config,
            watch_debounce: a
                .watch_debounce
                .or(file_debounce)
                .unwrap_or(d.watch_debounce),
            bind: a.listen.bind.or(file.bind).unwrap_or(d.bind),
            http_port: a.listen.http_port.or(file.http_port).unwrap_or(d.http_port),
            socks_port: a
                .listen
                .socks_port
                .or(file.socks_port)
                .unwrap_or(d.socks_port),
            auth,
            connect_timeout: a
                .connect_timeout
                .or(file_connect)
                .unwrap_or(d.connect_timeout),
            max_connections: a
                .connection
                .max_connections
                .or(file.max_connections)
                .unwrap_or(d.max_connections),
            tcp_keepalive_idle: a
                .connection
                .tcp_keepalive
                .or(file_idle)
                .unwrap_or(d.tcp_keepalive_idle),
            tcp_keepalive_interval: a
                .connection
                .tcp_keepalive_interval
                .or(file_interval)
                .unwrap_or(d.tcp_keepalive_interval),
            tcp_keepalive_retries: a
                .connection
                .tcp_keepalive_retries
                .or(file_retries)
                .unwrap_or(d.tcp_keepalive_retries),
            allow,
            block,
            block_lists,
            allow_missing_block_list: a.allow_missing_block_list
                || file.allow_missing_block_list.unwrap_or(false),
            block_private: a.connection.block_private || file.block_private.unwrap_or(false),
            mitm_ca_cert: mitm.ca_cert,
            mitm_ca_key: mitm.ca_key,
            mitm_ca_p12: mitm.ca_p12,
            mitm_ca_passphrase: mitm.ca_passphrase,
            mitm_ca_passphrase_file: mitm.ca_passphrase_file,
            mitm_cert_ttl: mitm.cert_ttl,
            mitm_cert_cache_max: mitm.cert_cache_max_entries,
            mitm_insecure_hosts: mitm.insecure_hosts,
            mitm_bypass_hosts: mitm.bypass_hosts,
            mitm_insecure: mitm.insecure,
            socks_block_web,
            error_page: a.mitm_log.error_page.or(file.error_page),
            log_level: logging.level,
            log_format: logging.format,
            http_access_log: logging.http_access_log,
            socks_log: logging.socks_log,
            profiles: file.profiles,
            routing: file.routing,
            passphrase_from_cli: cli.passphrase_from_cli,
            auth_password_from_cli: cli.auth_password_from_cli,
            file_secrets,
            deprecations,
        })
    }

    /// Apply the `FATAL` startup validation rules (also used to reject a hot-reload).
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.compile().map(|_| ())
    }

    /// [`Self::validate`] and return the compiled [`Router`], so startup and the subcommands
    /// compile the routing rules once.
    pub fn compile(&self) -> Result<Router, ConfigError> {
        self.compile_with(&self.routing_input())
    }

    /// [`Self::compile`] against an already-built [`Self::routing_input`], so callers that
    /// also build the routing state from it (hot-reload) build it only once.
    pub fn compile_with(&self, input: &RoutingInput) -> Result<Router, ConfigError> {
        if self.http_port == 0 && self.socks_port == 0 {
            return Err(ConfigError::NoListeners);
        }
        if self.mitm_ca_p12.is_some() && (self.mitm_ca_cert.is_some() || self.mitm_ca_key.is_some())
        {
            return Err(ConfigError::AmbiguousCaSource);
        }
        if self.mitm_ca_cert.is_some() != self.mitm_ca_key.is_some() {
            return Err(ConfigError::IncompletePemCa);
        }
        if self.mitm_ca_passphrase.is_some() && self.mitm_ca_passphrase_file.is_some() {
            return Err(ConfigError::ConflictingPassphrase);
        }
        if self.mitm_cert_ttl < MIN_MITM_CERT_TTL {
            return Err(ConfigError::CertTtlTooShort(self.mitm_cert_ttl));
        }
        self.mitm_insecure_rules()?;
        self.mitm_bypass_rules()?;
        if self.block_lists.len() > MAX_LISTS {
            return Err(ConfigError::BlockLists(BlocklistError::TooMany(
                self.block_lists.len(),
            )));
        }
        if self.connect_timeout.is_zero() {
            return Err(ConfigError::ZeroConnectTimeout);
        }
        self.validate_keepalive()?;
        // The routing model (profile shapes, password sources, profile references, self-loops
        // against the active listeners, and every rule/bypass/composite profile) is validated by
        // the engine exactly as it is compiled, so delegate there and map its errors onto
        // `ConfigError` with identical messages.
        input.compile().map_err(ConfigError::from)
    }

    /// Everything the engine needs to validate and compile the routing model, built from this
    /// merged configuration: declared profiles, the `[routing]` table, the global filter, MITM
    /// state, the active listener addresses (for self-loop detection), and upstream timeouts.
    pub fn routing_input(&self) -> RoutingInput {
        {
            let mut routing_input = RoutingInput::default();
            routing_input.profiles = self.profiles.clone();
            routing_input.routing = self.routing.clone();
            routing_input.filter = self.host_filter();
            routing_input.mitm_enabled = self.mitm_enabled();
            routing_input.listeners = self
                .active_ports()
                .into_iter()
                .map(|port| SocketAddr::new(self.bind, port))
                .collect();
            routing_input.keepalive = self.tcp_keepalive_settings();
            routing_input.connect_timeout = self.connect_timeout;
            routing_input
        }
    }

    /// [`Self::routing_input`] plus the loaded blocklists, with the `allow` rules as exceptions,
    /// and the filter that fits what was loaded ([`Self::host_filter_with`]).
    pub fn routing_input_with(&self, block_lists: Option<&BlocklistFiles>) -> RoutingInput {
        let mut routing_input = self.routing_input();
        if let Some(files) = block_lists {
            routing_input.filter = self.host_filter_with(files);
            routing_input.blocklists = Some(
                BlocklistPolicy::all(Arc::clone(files.lists())).with_exceptions(self.allow.clone()),
            );
        }
        routing_input
    }

    /// Parse `mitm_insecure_hosts` into filter rules; the first invalid rule is an error.
    pub fn mitm_insecure_rules(&self) -> Result<Vec<FilterRule>, ConfigError> {
        self.mitm_insecure_hosts
            .iter()
            .map(|rule| {
                rule.parse::<FilterRule>()
                    .map_err(|message| ConfigError::InvalidMitmInsecureHost {
                        rule: rule.clone(),
                        message,
                    })
            })
            .collect()
    }

    /// Parse `mitm_bypass_hosts` into filter rules; the first invalid rule is an error.
    pub fn mitm_bypass_rules(&self) -> Result<Vec<FilterRule>, ConfigError> {
        self.mitm_bypass_hosts
            .iter()
            .map(|rule| {
                rule.parse::<FilterRule>()
                    .map_err(|message| ConfigError::InvalidMitmBypassHost {
                        rule: rule.clone(),
                        message,
                    })
            })
            .collect()
    }

    /// Whether `host` (hostname or IP literal, brackets optional) matches a valid
    /// `mitm_bypass_hosts` rule, mirroring the engine's `MitmInterceptor::should_bypass`.
    pub fn mitm_bypass_matches(&self, host: &str) -> bool {
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let ip = host.parse::<IpAddr>().ok();
        self.mitm_bypass_hosts
            .iter()
            .filter_map(|rule| rule.parse::<FilterRule>().ok())
            .any(|rule| match ip {
                Some(ip) => rule.matches_ip(ip),
                None => rule.matches_domain(host),
            })
    }

    /// Upstream TLS verification mode: blind trust wins over the host list, else strict.
    ///
    /// Invalid host rules are rejected by [`Config::validate`]; any left on an unvalidated
    /// config are skipped here, so they never widen the insecure set.
    pub fn upstream_tls(&self) -> UpstreamTlsVerification {
        if self.mitm_insecure {
            UpstreamTlsVerification::InsecureAll
        } else if !self.mitm_insecure_hosts.is_empty() {
            UpstreamTlsVerification::AllowInsecureHosts(
                self.mitm_insecure_hosts
                    .iter()
                    .filter_map(|rule| rule.parse::<FilterRule>().ok())
                    .collect(),
            )
        } else {
            UpstreamTlsVerification::Strict
        }
    }

    /// MITM settings (CA source, passphrase sources, leaf TTL, cache cap, upstream TLS,
    /// bypass hosts), independent of how this configuration was loaded.
    ///
    /// Invalid bypass rules are rejected by [`Config::validate`]; any left on an unvalidated
    /// config are skipped here.
    pub fn mitm_options(&self) -> MitmOptions {
        {
            let mut mitm_options = MitmOptions::default();
            mitm_options.ca = self.ca_source();
            mitm_options.passphrase = self.mitm_ca_passphrase.clone();
            mitm_options.passphrase_file = self.mitm_ca_passphrase_file.clone();
            mitm_options.cert_ttl = self.mitm_cert_ttl;
            mitm_options.cert_cache_max = self.mitm_cert_cache_max;
            mitm_options.upstream_tls = self.upstream_tls();
            mitm_options.bypass_hosts = self
                .mitm_bypass_hosts
                .iter()
                .filter_map(|rule| rule.parse::<FilterRule>().ok())
                .collect();
            mitm_options
        }
    }

    /// [`Self::mitm_options`] with the passphrase file already read, because the engine would
    /// read a file of any kind and size. Nothing is read while MITM is off.
    pub(crate) fn resolved_mitm_options(&self) -> Result<MitmOptions, PassphraseError> {
        let mut options = self.mitm_options();
        if options.enabled() {
            if let Some(path) = options.passphrase_file.take() {
                let passphrase =
                    read_secret_file(&path).map_err(|source| PassphraseError { path, source })?;
                options.passphrase = Some(passphrase);
            }
        }
        Ok(options)
    }

    /// Load the proxy error-page template: the `--error-page` file, or the built-in page.
    ///
    /// The error names the path, for a `FATAL` startup or `validate` message.
    pub fn error_page_template(&self) -> Result<ErrorPageTemplate, String> {
        match &self.error_page {
            Some(path) => ErrorPageTemplate::from_file(path)
                .map_err(|e| format!("cannot read --error-page {}: {e}", path.display())),
            None => Ok(ErrorPageTemplate::builtin()),
        }
    }

    /// Startup warnings about relaxed upstream TLS verification (empty unless MITM is on).
    pub fn mitm_tls_warnings(&self) -> Vec<String> {
        if !self.mitm_enabled() {
            return Vec::new();
        }
        if self.mitm_insecure {
            return vec![
                "WARN: MITM blind-trust mode (--mitm-insecure) is enabled: upstream HTTPS \
                 certificates will NOT be verified for any destination"
                    .to_string(),
            ];
        }
        if !self.mitm_insecure_hosts.is_empty() {
            return vec![format!(
                "WARN: MITM upstream TLS certificate verification is skipped for {} \
                 --mitm-insecure-host rule(s): {}",
                self.mitm_insecure_hosts.len(),
                self.mitm_insecure_hosts.join(",")
            )];
        }
        Vec::new()
    }

    /// Warning about `https` profiles that do not verify their proxy's TLS certificate (empty
    /// when all of them do). Shown at startup, by `validate`, and when a reload changes it.
    pub fn upstream_tls_warnings(&self) -> Vec<String> {
        let insecure: Vec<&str> = self
            .profiles
            .iter()
            .filter(|(_, p)| p.kind == ProfileType::Https && p.tls_insecure_skip_verify)
            .map(|(name, _)| name.as_str())
            .collect();
        if insecure.is_empty() {
            return Vec::new();
        }
        vec![format!(
            "WARN: upstream proxy TLS certificate verification is skipped for {} https \
             profile(s) with tls_insecure_skip_verify: {}",
            insecure.len(),
            insecure.join(",")
        )]
    }

    /// Listener settings, independent of how this configuration was loaded.
    pub fn server_options(&self) -> ServerOptions {
        {
            let mut server_options = ServerOptions::default();
            server_options.bind = self.bind;
            server_options.http_port = self.http_port;
            server_options.socks_port = self.socks_port;
            server_options.max_connections = self.max_connections;
            server_options.keepalive = self.tcp_keepalive_settings();
            server_options
        }
    }

    fn validate_keepalive(&self) -> Result<(), ConfigError> {
        if self.tcp_keepalive_idle.is_zero() {
            return Ok(());
        }
        let secs = Duration::from_secs(1)..=MAX_TCP_KEEPALIVE_DURATION;
        let fmt = |d: Duration| humantime::format_duration(d).to_string();
        if !secs.contains(&self.tcp_keepalive_idle) {
            return Err(ConfigError::InvalidKeepalive(format!(
                "--tcp-keepalive must be 0s (disabled) or between 1s and {}s (got {})",
                MAX_TCP_KEEPALIVE_DURATION.as_secs(),
                fmt(self.tcp_keepalive_idle)
            )));
        }
        if !secs.contains(&self.tcp_keepalive_interval) {
            return Err(ConfigError::InvalidKeepalive(format!(
                "--tcp-keepalive-interval must be between 1s and {}s (got {})",
                MAX_TCP_KEEPALIVE_DURATION.as_secs(),
                fmt(self.tcp_keepalive_interval)
            )));
        }
        if !(1..=MAX_TCP_KEEPALIVE_RETRIES).contains(&self.tcp_keepalive_retries) {
            return Err(ConfigError::InvalidKeepalive(format!(
                "--tcp-keepalive-retries must be between 1 and {MAX_TCP_KEEPALIVE_RETRIES} (got {})",
                self.tcp_keepalive_retries
            )));
        }
        Ok(())
    }

    /// Whether `name` is a declared or built-in profile.
    pub fn has_profile(&self, name: &str) -> bool {
        name == PROFILE_DIRECT || name == PROFILE_BLOCK || self.profiles.contains_key(name)
    }

    /// Declared profiles plus the built-in `direct` and `block` profiles (unless redeclared).
    pub fn profiles_with_builtins(&self) -> BTreeMap<String, ProfileConfig> {
        let mut all = self.profiles.clone();
        for (name, kind) in [
            (PROFILE_DIRECT, ProfileType::Direct),
            (PROFILE_BLOCK, ProfileType::Block),
        ] {
            all.entry(name.to_string())
                .or_insert_with(|| ProfileConfig::of_kind(kind));
        }
        all
    }

    /// Ports of the listeners this configuration enables.
    pub fn active_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = [self.http_port, self.socks_port]
            .into_iter()
            .filter(|p| *p > 0)
            .collect();
        ports.dedup();
        ports
    }

    /// The configured TCP keepalive parameters, or `None` when keepalive is disabled.
    pub fn tcp_keepalive_settings(&self) -> Option<KeepaliveSettings> {
        (!self.tcp_keepalive_idle.is_zero()).then_some(KeepaliveSettings {
            idle: self.tcp_keepalive_idle,
            interval: self.tcp_keepalive_interval,
            retries: self.tcp_keepalive_retries,
        })
    }

    /// The configured global destination filter, or `None` when unfiltered. With blocklist
    /// files, `allow` rules only hold exceptions and never form an allowlist. `block_private`
    /// counts as `block` rules.
    ///
    /// It takes the blocklist files as loaded; see [`Self::host_filter_with`].
    pub fn host_filter(&self) -> Option<HostFilter> {
        self.build_filter(!self.block_lists.is_empty())
    }

    /// [`Self::host_filter`] next to the blocklist files as they were loaded. While
    /// `allow_missing_block_list` lets a file be missing, `allow` stays an allowlist: exceptions
    /// to lists that block nothing would allow every destination.
    pub fn host_filter_with(&self, files: &BlocklistFiles) -> Option<HostFilter> {
        self.build_filter(!self.allow_missing_block_list || files.all_loaded())
    }

    fn build_filter(&self, with_blocklists: bool) -> Option<HostFilter> {
        let allow = self.allow.clone();
        let mut block = self.block.clone();
        if self.block_private {
            block.extend(private_network_rules());
        }
        if with_blocklists {
            HostFilter::from_lists_with_blocklists(allow, block)
        } else {
            HostFilter::from_lists(allow, block)
        }
    }

    /// The configured MITM CA source, or `None` when MITM mode is OFF.
    pub fn ca_source(&self) -> Option<CaSource> {
        match (&self.mitm_ca_p12, &self.mitm_ca_cert, &self.mitm_ca_key) {
            (Some(path), None, None) => Some(CaSource::Pkcs12 { path: path.clone() }),
            (None, Some(cert), Some(key)) => Some(CaSource::Pem {
                cert: cert.clone(),
                key: key.clone(),
            }),
            _ => None,
        }
    }

    /// Whether HTTPS MITM inspection is enabled (a complete CA source is configured).
    pub fn mitm_enabled(&self) -> bool {
        self.ca_source().is_some()
    }

    /// Whether both listeners share one port (single-port first-byte multiplexing).
    pub fn is_multiplexed(&self) -> bool {
        self.http_port > 0 && self.http_port == self.socks_port
    }

    /// Whether the bind address is reachable beyond the local host.
    pub fn is_non_loopback_bind(&self) -> bool {
        !self.bind.is_loopback()
    }

    /// Startup `INFO` notices (security and configuration hints), in display order.
    pub fn notices(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.is_non_loopback_bind() {
            out.push(if self.auth.enabled() {
                format!(
                    "SECURITY NOTICE: binding to non-loopback address {}; clients send the proxy \
                     password in clear text, so use it only on a trusted network",
                    self.bind
                )
            } else {
                format!(
                    "SECURITY NOTICE: binding to non-loopback address {}; rusty-conduit-switch is \
                     running with NO inbound authentication, so anyone who can reach this address \
                     can use the proxy; set --auth-user and --auth-password-file to require a \
                     password",
                    self.bind
                )
            });
        }
        if self.passphrase_from_cli {
            out.push(
                "NOTICE: --mitm-ca-passphrase was passed on the command line, where it may be \
                 visible to other users and shell history; prefer \
                 RUSTY_CONDUIT_SWITCH_MITM_CA_PASSPHRASE or --mitm-ca-passphrase-file"
                    .to_string(),
            );
        }
        if self.watch_config && self.config_path.is_none() {
            out.push(
                "NOTICE: --watch-config has no effect without --config (nothing to watch)"
                    .to_string(),
            );
        }
        if !self.allow.is_empty() && self.block.is_empty() {
            if self.block_private {
                out.push(
                    "NOTICE: with --block-private, --allow rules are exceptions to the blocked \
                     networks, not an allowlist: every other destination is allowed"
                        .to_string(),
                );
            } else if !self.block_lists.is_empty() {
                let mut notice = "NOTICE: with --block-list, --allow rules are exceptions to the \
                                  blocklists, not an allowlist: every other destination is allowed"
                    .to_string();
                if self.allow_missing_block_list {
                    notice.push_str(
                        ". If a file cannot be used, they stay an allowlist until a reload or \
                         restart finds every file",
                    );
                }
                out.push(notice);
            }
        }
        out.extend(self.deprecations.iter().cloned());
        out
    }

    /// Warnings about secrets in clear text on the command line or in the config file.
    pub fn inline_secret_warnings(&self) -> Vec<String> {
        const CLI: &str = "the command line";
        let mut out = Vec::new();
        if self.auth_password_from_cli {
            out.push(inline_secret_warning(CLI, "auth.password"));
        }
        if self.passphrase_from_cli {
            out.push(inline_secret_warning(CLI, "mitm.ca_passphrase"));
        }
        for key in &self.file_secrets {
            out.push(inline_secret_warning("the config file", key));
        }
        out.iter().map(|w| format!("WARN: {w}")).collect()
    }

    /// Warnings about files with secrets that other users can access (Unix). Looks at the files.
    /// The config file counts only when it holds a secret itself.
    pub fn secret_file_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut check = |path: Option<&PathBuf>, label: &str| {
            let warning = path.and_then(|path| check_secret_file_permissions(path, label));
            out.extend(warning.map(|w| format!("WARN: {w}")));
        };
        if !self.file_secrets.is_empty() {
            check(self.config_path.as_ref(), "--config");
        }
        check(self.auth.password_file.as_ref(), "auth.password_file");
        check(
            self.mitm_ca_passphrase_file.as_ref(),
            "mitm.ca_passphrase_file",
        );
        check(self.mitm_ca_key.as_ref(), "mitm.ca_key");
        check(self.mitm_ca_p12.as_ref(), "mitm.ca_p12");
        for (name, profile) in &self.profiles {
            check(
                profile.password_file.as_ref(),
                &format!("profiles.{name}.password_file"),
            );
        }
        out
    }

    /// One-line configuration summary for the startup banner (never includes secrets).
    pub fn summary(&self) -> String {
        fn port(p: u16) -> String {
            if p == 0 {
                "disabled".to_string()
            } else {
                p.to_string()
            }
        }
        fn path(p: &Option<PathBuf>) -> String {
            p.as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_string())
        }
        fn cap(n: usize) -> String {
            if n == 0 {
                "unlimited".to_string()
            } else {
                n.to_string()
            }
        }
        let mitm = match self.ca_source() {
            Some(CaSource::Pem { .. }) => "on(pem)",
            Some(CaSource::Pkcs12 { .. }) => "on(pkcs12)",
            None => "off",
        };
        let keepalive = match self.tcp_keepalive_settings() {
            Some(ka) => format!(
                "{}/{}x{}",
                humantime::format_duration(ka.idle),
                humantime::format_duration(ka.interval),
                ka.retries
            ),
            None => "off".to_string(),
        };
        let upstream_tls = match self.upstream_tls() {
            UpstreamTlsVerification::Strict => "strict".to_string(),
            UpstreamTlsVerification::AllowInsecureHosts(rules) => {
                format!("insecure_hosts({})", rules.len())
            }
            UpstreamTlsVerification::InsecureAll => "insecure_all".to_string(),
        };
        let filter = self
            .host_filter()
            .map(|f| format!(" filter={}({})", f.mode_str(), f.len()))
            .unwrap_or_default();
        let blocklists = match self.block_lists.len() {
            0 => String::new(),
            n => format!(" blocklists={n}"),
        };
        format!(
            "bind={} http_port={} socks_port={} multiplexed={} auth={} max_connections={} \
             connect_timeout={} tcp_keepalive={keepalive} mitm={mitm} mitm_cert_ttl={} \
             mitm_cert_cache_max_entries={} mitm_upstream_tls={upstream_tls} mitm_bypass_hosts={} socks_block_web={} error_page={} log_level={} \
             log_format={} \
             http_access_log={} socks_log={} profiles={} rules={} watch_config={} config={}{filter}{blocklists}",
            self.bind,
            port(self.http_port),
            port(self.socks_port),
            self.is_multiplexed(),
            if self.auth.enabled() { "on" } else { "off" },
            cap(self.max_connections),
            humantime::format_duration(self.connect_timeout),
            humantime::format_duration(self.mitm_cert_ttl),
            cap(self.mitm_cert_cache_max),
            self.mitm_bypass_hosts.len(),
            self.socks_block_web,
            self.error_page
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "builtin".to_string()),
            self.log_level,
            self.log_format,
            path(&self.http_access_log),
            path(&self.socks_log),
            self.profiles_with_builtins().len(),
            self.routing.rule_count(),
            self.watch_config,
            path(&self.config_path),
        )
    }
}

fn parse_watch_debounce(s: &str) -> Result<Duration, String> {
    let value = humantime::parse_duration(s).map_err(|e| format!("{s:?}: {e}"))?;
    if !WATCH_DEBOUNCE_RANGE.contains(&value) {
        return Err(format!("{s:?}: must be between 10ms and 60s"));
    }
    Ok(value)
}

fn file_duration(key: &'static str, raw: Option<&str>) -> Result<Option<Duration>, ConfigError> {
    raw.map(|s| {
        humantime::parse_duration(s).map_err(|e| ConfigError::InvalidFileValue {
            key,
            message: format!("{s:?}: {e}"),
        })
    })
    .transpose()
}

fn file_filter_rules(
    key: &'static str,
    raw: Option<Vec<String>>,
) -> Result<Vec<FilterRule>, ConfigError> {
    let Some(entries) = raw else {
        return Ok(Vec::new());
    };
    entries
        .into_iter()
        .map(|s| {
            s.parse::<FilterRule>()
                .map_err(|message| ConfigError::InvalidFileValue { key, message })
        })
        .collect()
}

/// Serializes tests (across modules) that read or mutate process environment variables.
#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::MutexGuard;

    /// Holds the env lock and restores a clean `RUSTY_CONDUIT_SWITCH_*` environment on drop.
    struct EnvGuard {
        _lock: MutexGuard<'static, ()>,
    }

    fn clear_env() {
        for (k, _) in std::env::vars() {
            if k.starts_with("RUSTY_CONDUIT_SWITCH_") || k.starts_with("RCS_TEST_") {
                std::env::remove_var(k);
            }
        }
    }

    impl EnvGuard {
        fn new(vars: &[(&str, &str)]) -> Self {
            let lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            clear_env();
            for (k, v) in vars {
                std::env::set_var(k, v);
            }
            Self { _lock: lock }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            clear_env();
        }
    }

    fn temp_file(contents: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "rusty-conduit-switch-config-test-{}-{}.toml",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::write(&path, contents).unwrap();
        path
    }

    fn cli(args: &[&str]) -> CliInput {
        let mut full = vec!["rusty-conduit-switch"];
        full.extend_from_slice(args);
        CliInput::try_parse_from(full).expect("cli parse")
    }

    fn load(args: &[&str]) -> Result<Config, ConfigError> {
        let cfg = Config::from_cli(cli(args))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn from_toml(text: &str) -> Result<Config, ConfigError> {
        let file = FileConfig::from_toml_str(text, Path::new("test.toml"))?;
        let cfg = Config::merge(CliInput::default(), Some(file))?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn defaults_when_nothing_is_set() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg, Config::default());
        assert_eq!(cfg.bind, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.http_port, 3128);
        assert_eq!(cfg.socks_port, 1080);
        assert_eq!(cfg.connect_timeout, Duration::from_secs(10));
        assert_eq!(cfg.watch_debounce, Duration::from_millis(300));
        assert_eq!(cfg.max_connections, 4096);
        assert_eq!(cfg.mitm_cert_ttl, Duration::from_secs(3600));
        assert_eq!(cfg.mitm_cert_cache_max, 10_240);
        assert_eq!(
            cfg.tcp_keepalive_settings(),
            Some(KeepaliveSettings::DEFAULT)
        );
        assert_eq!(cfg.log_level, LogLevel::Info);
        assert_eq!(cfg.log_format, LogFormat::Text);
        assert!(!cfg.watch_config);
        assert!(!cfg.mitm_enabled());
        assert!(!cfg.is_multiplexed());
        assert!(cfg.notices().is_empty());
        assert_eq!(cfg.routing.default, OneOrMany::One("direct".into()));
        assert!(cli(&[]).args.command.is_none());
    }

    const FULL_TOML: &str = r#"
bind = "10.0.0.1"
http_port = 1111
socks_port = 2222
watch_config = true
watch_debounce = "1s"
connect_timeout = "5s"
max_connections = 77

socks_block_web = true

[tcp_keepalive]
idle = "30s"
interval = "3s"
retries = 4

[filter]
block = ["*.ads.example", "10.9.0.0/16"]

[mitm]
ca_p12 = "/file/ca.p12"
ca_passphrase_file = "/file/pass"
cert_ttl = "30m"
cert_cache_max = 99

[logging]
level = "debug"
format = "json"
http_access_log = "/file/http.log"
socks_log = "/file/socks.log"
"#;

    #[test]
    fn toml_overrides_defaults() {
        let _env = EnvGuard::new(&[]);
        let path = temp_file(FULL_TOML);
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.bind, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.http_port, 1111);
        assert_eq!(cfg.socks_port, 2222);
        assert!(cfg.watch_config);
        assert_eq!(cfg.watch_debounce, Duration::from_secs(1));
        assert_eq!(cfg.connect_timeout, Duration::from_secs(5));
        assert_eq!(cfg.max_connections, 77);
        assert_eq!(
            cfg.tcp_keepalive_settings(),
            Some(KeepaliveSettings {
                idle: Duration::from_secs(30),
                interval: Duration::from_secs(3),
                retries: 4
            })
        );
        assert_eq!(cfg.block.len(), 2);
        assert_eq!(cfg.host_filter().unwrap().mode_str(), "block");
        assert_eq!(cfg.mitm_ca_p12, Some(PathBuf::from("/file/ca.p12")));
        assert_eq!(cfg.mitm_cert_ttl, Duration::from_secs(1800));
        assert_eq!(cfg.mitm_cert_cache_max, 99);
        assert!(cfg.socks_block_web);
        assert_eq!(cfg.log_level, LogLevel::Debug);
        assert_eq!(cfg.log_format, LogFormat::Json);
        assert_eq!(cfg.http_access_log, Some(PathBuf::from("/file/http.log")));
        assert_eq!(cfg.socks_log, Some(PathBuf::from("/file/socks.log")));
        fs::remove_file(path).ok();
    }

    #[test]
    fn flat_and_deprecated_toml_keys() {
        let _env = EnvGuard::new(&[]);

        // (a) flat form
        let flat = from_toml(
            "tcp_keepalive = \"30s\"\n\
             tcp_keepalive_interval = \"5s\"\n\
             tcp_keepalive_retries = 2\n\
             allow = [\"*.ok.example\"]\n\
             [mitm]\n\
             cert_cache_max_entries = 11\n",
        )
        .unwrap();
        assert_eq!(
            flat.tcp_keepalive_settings(),
            Some(KeepaliveSettings {
                idle: Duration::from_secs(30),
                interval: Duration::from_secs(5),
                retries: 2,
            })
        );
        assert_eq!(flat.host_filter().unwrap().mode_str(), "allow");
        assert_eq!(flat.mitm_cert_cache_max, 11);
        assert!(flat.notices().is_empty());

        // (b) old table form yields the same values plus the three NOTICEs
        let legacy = from_toml(
            "[tcp_keepalive]\n\
             idle = \"30s\"\n\
             interval = \"5s\"\n\
             retries = 2\n\
             [filter]\n\
             allow = [\"*.ok.example\"]\n\
             [mitm]\n\
             cert_cache_max = 11\n",
        )
        .unwrap();
        assert_eq!(
            legacy.tcp_keepalive_settings(),
            flat.tcp_keepalive_settings()
        );
        assert_eq!(legacy.host_filter().unwrap().mode_str(), "allow");
        assert_eq!(legacy.mitm_cert_cache_max, 11);
        let notices = legacy.notices();
        assert!(notices.iter().any(|n| n == "NOTICE: TOML [tcp_keepalive] table is deprecated; use top-level tcp_keepalive, tcp_keepalive_interval, tcp_keepalive_retries"));
        assert!(notices.iter().any(
            |n| n == "NOTICE: TOML [filter] table is deprecated; use top-level allow and block"
        ));
        assert!(notices.iter().any(|n| n
            == "NOTICE: TOML mitm.cert_cache_max is deprecated; use mitm.cert_cache_max_entries"));

        // (c) flat tcp_keepalive + tcp_keepalive_interval without [filter]
        let flat_ka = from_toml(
            "tcp_keepalive = \"30s\"\n\
             tcp_keepalive_interval = \"7s\"\n",
        )
        .unwrap();
        assert_eq!(flat_ka.tcp_keepalive_idle, Duration::from_secs(30));
        assert_eq!(flat_ka.tcp_keepalive_interval, Duration::from_secs(7));
        assert!(flat_ka.notices().is_empty());

        // (d) tcp_keepalive = "x" errors with a message naming tcp_keepalive
        let err = from_toml("tcp_keepalive = \"x\"\n").unwrap_err();
        assert!(
            matches!(
                &err,
                ConfigError::InvalidFileValue {
                    key: "tcp_keepalive",
                    ..
                }
            ),
            "{err}"
        );
        assert!(err.to_string().contains("tcp_keepalive"), "{err}");

        let err = FileConfig::from_toml_str(
            "[tcp_keepalive]\nidle = \"1m\"\nbogus = 1\n",
            Path::new("x.toml"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");

        let err =
            FileConfig::from_toml_str("tcp_keepalive = 5\n", Path::new("x.toml")).unwrap_err();
        assert!(
            err.to_string().contains("expected a duration string"),
            "{err}"
        );
    }

    #[test]
    fn env_overrides_toml() {
        let path = temp_file(FULL_TOML);
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SWITCH_CONFIG", path.to_str().unwrap()),
            ("RUSTY_CONDUIT_SWITCH_BIND", "::1"),
            ("RUSTY_CONDUIT_SWITCH_HTTP_PORT", "3333"),
            ("RUSTY_CONDUIT_SWITCH_SOCKS_PORT", "4444"),
            ("RUSTY_CONDUIT_SWITCH_WATCH_CONFIG", "false"),
            ("RUSTY_CONDUIT_SWITCH_CONNECT_TIMEOUT", "7s"),
            ("RUSTY_CONDUIT_SWITCH_TCP_KEEPALIVE_IDLE", "0s"),
            ("RUSTY_CONDUIT_SWITCH_MITM_CERT_TTL", "2h"),
            ("RUSTY_CONDUIT_SWITCH_SOCKS_BLOCK_WEB", "false"),
            ("RUSTY_CONDUIT_SWITCH_LOG_LEVEL", "VERBOSE"),
            ("RUSTY_CONDUIT_SWITCH_BLOCK", "evil.example,10.0.0.0/8"),
        ]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.config_path, Some(path.clone()));
        assert_eq!(cfg.bind, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.http_port, 3333);
        assert_eq!(cfg.socks_port, 4444);
        assert!(!cfg.watch_config, "env false overrides toml true");
        assert_eq!(cfg.connect_timeout, Duration::from_secs(7));
        assert_eq!(cfg.tcp_keepalive_settings(), None);
        assert_eq!(cfg.mitm_cert_ttl, Duration::from_secs(7200));
        assert!(!cfg.socks_block_web);
        assert_eq!(cfg.log_level, LogLevel::Verbose);
        assert_eq!(
            cfg.block
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["evil.example", "10.0.0.0/8"]
        );
        // Not set in env: falls through to TOML.
        assert_eq!(cfg.log_format, LogFormat::Json);
        assert_eq!(cfg.max_connections, 77);
        fs::remove_file(path).ok();
    }

    #[test]
    fn deprecated_cli_aliases_and_precedence() {
        let _env = EnvGuard::new(&[]);

        // (a) --tcp-keepalive-idle 0s sets tcp_keepalive_idle to zero and emits deprecation NOTICE
        let cfg = load(&["--tcp-keepalive-idle", "0s"]).unwrap();
        assert!(cfg.tcp_keepalive_idle.is_zero());
        assert!(cfg.notices().iter().any(|n| n == "NOTICE: --tcp-keepalive-idle / RUSTY_CONDUIT_SWITCH_TCP_KEEPALIVE_IDLE is deprecated; use --tcp-keepalive / RUSTY_CONDUIT_SWITCH_TCP_KEEPALIVE"));

        // (b) --mitm-cert-cache-max 7 sets mitm_cert_cache_max == 7 and emits deprecation NOTICE
        let cfg = load(&["--mitm-cert-cache-max", "7"]).unwrap();
        assert_eq!(cfg.mitm_cert_cache_max, 7);
        assert!(cfg.notices().iter().any(|n| n == "NOTICE: --mitm-cert-cache-max / RUSTY_CONDUIT_SWITCH_MITM_CERT_CACHE_MAX is deprecated; use --mitm-cert-cache-max-entries / RUSTY_CONDUIT_SWITCH_MITM_CERT_CACHE_MAX_ENTRIES"));

        // (c) --tcp-keepalive 30s --tcp-keepalive-idle 5s keeps 30s
        let cfg = load(&["--tcp-keepalive", "30s", "--tcp-keepalive-idle", "5s"]).unwrap();
        assert_eq!(cfg.tcp_keepalive_idle, Duration::from_secs(30));

        // (d) --tcp-keepalive 0s produces no deprecation NOTICE
        let cfg = load(&["--tcp-keepalive", "0s"]).unwrap();
        assert!(cfg.tcp_keepalive_idle.is_zero());
        assert!(cfg.notices().is_empty());
    }

    #[test]
    fn cli_overrides_env_and_toml() {
        let path = temp_file(FULL_TOML);
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SWITCH_CONFIG", path.to_str().unwrap()),
            ("RUSTY_CONDUIT_SWITCH_BIND", "::1"),
            ("RUSTY_CONDUIT_SWITCH_HTTP_PORT", "3333"),
            ("RUSTY_CONDUIT_SWITCH_LOG_LEVEL", "VERBOSE"),
            ("RUSTY_CONDUIT_SWITCH_CONNECT_TIMEOUT", "7s"),
        ]);
        let cfg = load(&[
            "--bind",
            "127.0.0.2",
            "--http-port",
            "5555",
            "--socks-port",
            "6666",
            "--log-level",
            "error",
            "--connect-timeout",
            "2s",
            "--max-connections",
            "5",
            "--tcp-keepalive-retries",
            "9",
        ])
        .unwrap();
        assert_eq!(cfg.bind, "127.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(cfg.http_port, 5555);
        assert_eq!(cfg.socks_port, 6666);
        assert_eq!(cfg.log_level, LogLevel::Error);
        assert_eq!(cfg.connect_timeout, Duration::from_secs(2));
        assert_eq!(cfg.max_connections, 5);
        assert_eq!(cfg.tcp_keepalive_retries, 9);
        // Not on CLI or env: from TOML.
        assert_eq!(cfg.socks_log, Some(PathBuf::from("/file/socks.log")));
        fs::remove_file(path).ok();
    }

    #[test]
    fn cli_config_path_overrides_env_config_path() {
        let env_path = temp_file("http_port = 1\n");
        let cli_path = temp_file("http_port = 2\n");
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SWITCH_CONFIG", env_path.to_str().unwrap())]);
        let cfg = load(&["--config", cli_path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.http_port, 2);
        fs::remove_file(env_path).ok();
        fs::remove_file(cli_path).ok();
    }

    #[test]
    fn boolean_flags_override_toml_only_when_explicit() {
        let _env = EnvGuard::new(&[]);
        let file = FileConfig {
            watch_config: Some(true),
            socks_block_web: Some(true),
            ..Default::default()
        };
        let c = cli(&[]);
        assert!(!c.watch_config_explicit && !c.socks_block_web_explicit);
        let cfg = Config::merge(c, Some(file.clone())).unwrap();
        assert!(cfg.watch_config && cfg.socks_block_web);

        let c = cli(&["--watch-config", "--socks-block-web"]);
        assert!(c.watch_config_explicit && c.socks_block_web_explicit);
        drop(_env);

        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SWITCH_WATCH_CONFIG", "0"),
            ("RUSTY_CONDUIT_SWITCH_SOCKS_BLOCK_WEB", "no"),
        ]);
        let cfg = Config::merge(cli(&[]), Some(file)).unwrap();
        assert!(!cfg.watch_config && !cfg.socks_block_web);
    }

    #[test]
    fn invalid_cli_values_are_rejected() {
        let _env = EnvGuard::new(&[]);
        for args in [
            &["x", "--log-level", "loud"][..],
            &["x", "--log-format", "xml"][..],
            &["x", "--bind", "not-an-ip"][..],
            &["x", "--http-port", "70000"][..],
            &["x", "--connect-timeout", "soon"][..],
            &["x", "--allow", "not a rule!"][..],
            &["x", "test-route"][..],
            &["x", "test-route", "--inbound", "ftp", "a.example"][..],
            &["x", "import-airswitch"][..],
            &["x", "bogus-subcommand"][..],
            &["x", "--socks-block-web-in-mitm"][..],
        ] {
            assert!(CliInput::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    // ---- Subcommands ----

    #[test]
    fn subcommand_validate() {
        let _env = EnvGuard::new(&[]);
        let c = cli(&["validate", "--config", "/etc/rcs.toml"]);
        assert_eq!(
            c.args.command,
            Some(Command::Validate {
                settings_only: false
            })
        );
        assert_eq!(
            c.args.config_flag.config,
            Some(PathBuf::from("/etc/rcs.toml"))
        );
        // --config is global: may also precede the subcommand.
        let c = cli(&["--config", "/a.toml", "validate"]);
        assert_eq!(
            c.args.command,
            Some(Command::Validate {
                settings_only: false
            })
        );
        assert_eq!(c.args.config_flag.config, Some(PathBuf::from("/a.toml")));
    }

    #[test]
    fn subcommand_test_route() {
        let _env = EnvGuard::new(&[]);
        let c = cli(&[
            "test-route",
            "--config",
            "c.toml",
            "--inbound",
            "socks",
            "db.internal:5432",
        ]);
        assert_eq!(
            c.args.command,
            Some(Command::TestRoute {
                inbound: Inbound::Socks,
                target: "db.internal:5432".into()
            })
        );
        assert_eq!(c.args.config_flag.config, Some(PathBuf::from("c.toml")));
        let c = cli(&["test-route", "https://example.com/a?b"]);
        assert_eq!(
            c.args.command,
            Some(Command::TestRoute {
                inbound: Inbound::Http,
                target: "https://example.com/a?b".into()
            })
        );
    }

    #[test]
    fn subcommand_import_airswitch() {
        let _env = EnvGuard::new(&[]);
        let c = cli(&[
            "import-airswitch",
            "OmegaOptions.bak",
            "-o",
            "out.toml",
            "--profile",
            "auto switch",
        ]);
        assert_eq!(
            c.args.command,
            Some(Command::ImportAirswitch {
                bak_path: "OmegaOptions.bak".into(),
                output: Some("out.toml".into()),
                profile: Some("auto switch".into()),
                force: false,
            })
        );
        let c = cli(&["import-airswitch", "a.bak", "--output", "o.toml", "--force"]);
        assert!(matches!(
            c.args.command,
            Some(Command::ImportAirswitch {
                force: true,
                output: Some(_),
                profile: None,
                ..
            })
        ));
    }

    // ---- Profiles, routing, credentials ----

    const ROUTING_TOML: &str = r#"
[profiles.corp]
type = "http"
host = "10.0.0.2"
port = 3128
username = "alice"
password_env = "RCS_TEST_CORP_PASS"
bypass = ["127.0.0.1", "::1", "localhost", "*.local"]

[profiles.bastion]
type = "socks5"
host = "127.0.0.1"
port = 1081

[profiles.secure_gw]
type = "https"
host = "proxy.example.com"
port = 8443

[profiles.legacy_socks]
type = "socks4a"
host = "10.0.0.5"
port = 1080

[profiles.per_scheme]
type = "fixed"
http_proxy = "corp"
fallback_proxy = "direct"

[routing]
default = "direct"

[[routing.rules]]
name = "rfc1918-to-corp"
cidr = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
target = "corp"

[[routing.rules]]
name = "internal-domains-with-failover"
host_wildcard = ["*.internal.example", "dev-*.corp.net"]
target = ["bastion", "corp"]

[[routing.rules]]
name = "block-telemetry"
host_regex = "^telemetry\\..*\\.example\\.com$"
target = "block"

[[routing.rules]]
name = "ssh-over-bastion"
port = [22, "2200-2299"]
host_levels = { min = 1, max = 3 }
weekday = ["mon", "fri"]
time = "09:00-17:30"
target = "bastion"

[[routing.rules]]
inbound = "socks"
host_wildcard = ["*.db.internal"]
target = "bastion"

[[routing.rules]]
url_wildcard = ["http://downloads.example.com/private/*"]
disabled = true
target = "corp"

[routing.socks]
default = "bastion"

[[routing.socks.rules]]
host_wildcard = ["*.local"]
target = "direct"
"#;

    #[test]
    fn full_routing_schema_parses_and_validates() {
        let _env = EnvGuard::new(&[]);
        let cfg = from_toml(ROUTING_TOML).unwrap();
        assert_eq!(cfg.profiles.len(), 5);
        assert_eq!(cfg.profiles["per_scheme"].kind, ProfileType::Composite);
        assert_eq!(cfg.profiles_with_builtins().len(), 7);
        assert_eq!(cfg.routing.rules.len(), 6);
        assert_eq!(cfg.routing.rule_count(), 7);
        let r = &cfg.routing.rules[1];
        assert_eq!(
            r.target,
            OneOrMany::Many(vec!["bastion".into(), "corp".into()])
        );
        let r = &cfg.routing.rules[3];
        assert_eq!(
            r.port.as_ref().unwrap().as_slice(),
            &[PortSpec::Port(22), PortSpec::Range("2200-2299".into())]
        );
        assert_eq!(
            r.host_levels,
            Some(HostLevels {
                min: Some(1),
                max: Some(3)
            })
        );
        assert_eq!(r.time, Some(OneOrMany::One("09:00-17:30".into())));
        assert_eq!(cfg.routing.rules[4].inbound, Some(Inbound::Socks));
        assert!(cfg.routing.rules[5].disabled);
        assert_eq!(
            cfg.routing.default_for(Inbound::Socks),
            &OneOrMany::One("bastion".into())
        );
        assert_eq!(
            cfg.routing.default_for(Inbound::Http),
            &OneOrMany::One("direct".into())
        );
        assert_eq!(
            cfg.profiles["secure_gw"].redacted_upstream(),
            "https://proxy.example.com:8443"
        );
        assert_eq!(
            cfg.profiles["corp"].redacted_upstream(),
            "http://10.0.0.2:3128"
        );
    }

    #[test]
    fn unknown_fields_and_types_are_rejected() {
        for bad in [
            "[profiles.x]\ntype = \"ftp\"\nhost = \"a\"\nport = 1\n",
            "[profiles.x]\ntype = \"http\"\nhost = \"a\"\nport = 1\nhots = \"typo\"\n",
            "[[routing.rules]]\nhost = \"a\"\ntarget = \"direct\"\nbogus = 1\n",
            "[[routing.rules]]\nhost = \"a\"\n",
            "[[routing.rules]]\ninbound = \"ftp\"\ntarget = \"direct\"\n",
        ] {
            assert!(
                matches!(from_toml(bad), Err(ConfigError::ParseFile { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn credential_sources_are_mutually_exclusive() {
        let _env = EnvGuard::new(&[]);
        for (a, b) in [
            ("password = \"p\"", "password_env = \"E\""),
            ("password = \"p\"", "password_file = \"/f\""),
            ("password_env = \"E\"", "password_file = \"/f\""),
        ] {
            let toml = format!(
                "[profiles.corp]\ntype = \"http\"\nhost = \"10.0.0.2\"\nport = 3128\n\
                 username = \"u\"\n{a}\n{b}\n"
            );
            let err = from_toml(&toml).unwrap_err();
            assert!(
                matches!(&err, ConfigError::AmbiguousPassword { profile } if profile == "corp"),
                "{err}"
            );
            assert!(!err.to_string().contains("\"p\""));
        }
        // A single source is fine.
        from_toml(
            "[profiles.corp]\ntype = \"socks5\"\nhost = \"h\"\nport = 1\nusername = \"u\"\npassword = \"p\"\n",
        )
        .unwrap();
    }

    #[test]
    fn credential_resolution_from_each_source() {
        let _env = EnvGuard::new(&[("RCS_TEST_CORP_PASS", "from-env")]);
        let mut p = ProfileConfig::of_kind(ProfileType::Http);
        assert_eq!(p.resolve_password("p").unwrap(), None);
        p.password = Some("inline".into());
        assert_eq!(p.resolve_password("p").unwrap().as_deref(), Some("inline"));
        assert!(!format!("{p:?}").contains("inline"), "Debug must redact");
        p.password = None;
        p.password_env = Some("RCS_TEST_CORP_PASS".into());
        assert_eq!(
            p.resolve_password("p").unwrap().as_deref(),
            Some("from-env")
        );
        p.password_env = Some("RCS_TEST_MISSING".into());
        assert!(matches!(
            p.resolve_password("p"),
            Err(RoutingError::ResolvePassword { .. })
        ));
        p.password_env = None;
        let path = temp_file("from-file\r\n");
        p.password_file = Some(path.clone());
        assert_eq!(
            p.resolve_password("p").unwrap().as_deref(),
            Some("from-file")
        );
        p.password = Some("x".into());
        assert!(matches!(
            p.resolve_password("p"),
            Err(RoutingError::AmbiguousPassword { .. })
        ));
        fs::remove_file(path).ok();
    }

    #[test]
    fn builtin_profiles_and_references() {
        let _env = EnvGuard::new(&[]);
        // Built-ins need no declaration.
        let cfg = from_toml("[routing]\ndefault = [\"block\", \"direct\"]\n").unwrap();
        assert!(cfg.has_profile("direct") && cfg.has_profile("block"));
        assert_eq!(
            cfg.profiles_with_builtins()["block"].kind,
            ProfileType::Block
        );
        // Re-declaring a built-in with its own type is fine; another type is not.
        from_toml("[profiles.direct]\ntype = \"direct\"\n").unwrap();
        assert!(matches!(
            from_toml("[profiles.direct]\ntype = \"http\"\nhost = \"h\"\nport = 1\n"),
            Err(ConfigError::InvalidProfile { .. })
        ));
        // Unknown references anywhere are rejected.
        for bad in [
            "[routing]\ndefault = \"nope\"\n",
            "[[routing.rules]]\nhost = \"a\"\ntarget = [\"direct\", \"nope\"]\n",
            "[routing.http]\ndefault = \"nope\"\n",
            "[[routing.socks.rules]]\nhost = \"a\"\ntarget = \"nope\"\n",
            "[profiles.c]\ntype = \"composite\"\nfallback_proxy = \"nope\"\n",
        ] {
            assert!(
                matches!(from_toml(bad), Err(ConfigError::UnknownProfile { .. })),
                "{bad}"
            );
        }
        assert!(matches!(
            from_toml("[routing]\ndefault = []\n"),
            Err(ConfigError::EmptyTarget { .. })
        ));
    }

    #[test]
    fn proxy_profiles_require_host_and_port() {
        let _env = EnvGuard::new(&[]);
        for bad in [
            "[profiles.p]\ntype = \"http\"\nport = 1\n",
            "[profiles.p]\ntype = \"socks5\"\nhost = \"\"\nport = 1\n",
            "[profiles.p]\ntype = \"https\"\nhost = \"h\"\n",
            "[profiles.p]\ntype = \"socks4a\"\nhost = \"h\"\nport = 0\n",
            "[profiles.p]\ntype = \"composite\"\n",
        ] {
            assert!(
                matches!(from_toml(bad), Err(ConfigError::InvalidProfile { .. })),
                "{bad}"
            );
        }
    }

    // ---- Self-loop detection ----

    fn loop_check(bind: &str, http: u16, socks: u16, host: &str, port: u16) -> bool {
        let toml = format!(
            "bind = \"{bind}\"\nhttp_port = {http}\nsocks_port = {socks}\n\
             [profiles.up]\ntype = \"socks5\"\nhost = \"{host}\"\nport = {port}\n"
        );
        match from_toml(&toml) {
            Ok(_) => false,
            Err(ConfigError::SelfLoop { profile, .. }) => {
                assert_eq!(profile, "up");
                true
            }
            Err(e) => panic!("unexpected error {e}"),
        }
    }

    #[test]
    fn self_loop_rejected() {
        let _env = EnvGuard::new(&[]);
        // Same bind address and listener port.
        assert!(loop_check("127.0.0.1", 3128, 1080, "127.0.0.1", 1080));
        assert!(loop_check("127.0.0.1", 3128, 1080, "127.0.0.1", 3128));
        assert!(loop_check("127.0.0.1", 3128, 1080, "localhost", 3128));
        assert!(loop_check(
            "127.0.0.1",
            3128,
            1080,
            "::ffff:127.0.0.1",
            1080
        ));
        assert!(loop_check("::1", 3128, 1080, "[::1]", 1080));
        assert!(loop_check("10.1.2.3", 8080, 8080, "10.1.2.3", 8080));
        // Unspecified bind: loopback and unspecified upstreams loop too.
        assert!(loop_check("0.0.0.0", 3128, 1080, "127.0.0.1", 3128));
        assert!(loop_check("0.0.0.0", 3128, 1080, "::1", 1080));
        assert!(loop_check("::", 3128, 1080, "localhost", 1080));
        assert!(loop_check("0.0.0.0", 3128, 1080, "0.0.0.0", 1080));
    }

    #[test]
    fn self_loop_not_reported_for_distinct_targets() {
        let _env = EnvGuard::new(&[]);
        // Different port (e.g. an ssh -D listener next to us).
        assert!(!loop_check("127.0.0.1", 3128, 1080, "127.0.0.1", 1081));
        // Disabled listener port is not a loop.
        assert!(!loop_check("127.0.0.1", 3128, 0, "127.0.0.1", 1080));
        // Different address on a specific bind.
        assert!(!loop_check("10.1.2.3", 3128, 1080, "127.0.0.1", 3128));
        assert!(!loop_check("127.0.0.1", 3128, 1080, "10.0.0.2", 3128));
        // Hostnames other than localhost are never resolved.
        assert!(!loop_check(
            "0.0.0.0",
            3128,
            1080,
            "proxy.example.com",
            3128
        ));
    }

    #[test]
    fn self_loop_uses_cli_overridden_listener() {
        let toml = temp_file("[profiles.up]\ntype = \"http\"\nhost = \"127.0.0.1\"\nport = 9999\n");
        let _env = EnvGuard::new(&[]);
        load(&["--config", toml.to_str().unwrap()]).unwrap();
        let err = load(&["--config", toml.to_str().unwrap(), "--http-port", "9999"]).unwrap_err();
        assert!(matches!(err, ConfigError::SelfLoop { .. }), "{err}");
        fs::remove_file(toml).ok();
    }

    // ---- Other FATAL validation rules ----

    #[test]
    fn fatal_rules() {
        let _env = EnvGuard::new(&[]);
        assert!(matches!(
            load(&["--http-port", "0", "--socks-port", "0"]),
            Err(ConfigError::NoListeners)
        ));
        load(&["--http-port", "0"]).unwrap();
        assert!(matches!(
            load(&["--mitm-ca-p12", "a.p12", "--mitm-ca-cert", "c.pem"]),
            Err(ConfigError::AmbiguousCaSource)
        ));
        assert!(matches!(
            load(&["--mitm-ca-cert", "c.pem"]),
            Err(ConfigError::IncompletePemCa)
        ));
        assert!(load(&["--mitm-ca-cert", "c.pem", "--mitm-ca-key", "k.pem"])
            .unwrap()
            .mitm_enabled());
        assert!(matches!(
            load(&[
                "--mitm-ca-passphrase",
                "x",
                "--mitm-ca-passphrase-file",
                "/p"
            ]),
            Err(ConfigError::ConflictingPassphrase)
        ));
        assert!(matches!(
            load(&["--mitm-cert-ttl", "9s"]),
            Err(ConfigError::CertTtlTooShort(_))
        ));
        // Combined allow + block produces BlockExcept
        let cfg = load(&["--allow", "test.domain.net", "--block", "*.domain.net"]).unwrap();
        assert!(matches!(
            cfg.host_filter(),
            Some(HostFilter::BlockExcept { .. })
        ));
        assert!(matches!(
            load(&["--connect-timeout", "0s"]),
            Err(ConfigError::ZeroConnectTimeout)
        ));
        assert!(matches!(
            load(&["--tcp-keepalive-retries", "0"]),
            Err(ConfigError::InvalidKeepalive(_))
        ));
        assert!(matches!(
            load(&["--tcp-keepalive-interval", "0s"]),
            Err(ConfigError::InvalidKeepalive(_))
        ));
        load(&["--tcp-keepalive-idle", "0s", "--tcp-keepalive-retries", "0"]).unwrap();
    }

    #[test]
    fn fatal_bad_config_file() {
        let _env = EnvGuard::new(&[]);
        assert!(matches!(
            load(&["--config", "/definitely/not/here.toml"]),
            Err(ConfigError::ReadFile { .. })
        ));
        for (text, key) in [
            ("[logging]\nlevel = \"loud\"\n", "logging.level"),
            ("[mitm]\ncert_ttl = \"forever\"\n", "mitm.cert_ttl"),
            ("connect_timeout = \"soon\"\n", "connect_timeout"),
            ("[tcp_keepalive]\nidle = \"x\"\n", "tcp_keepalive.idle"),
            ("[filter]\nallow = [\"not a rule!\"]\n", "filter.allow"),
        ] {
            match from_toml(text) {
                Err(ConfigError::InvalidFileValue { key: k, .. }) => assert_eq!(k, key),
                other => panic!("{text}: {other:?}"),
            }
        }
        assert!(matches!(
            from_toml("unknown_key = 1\n"),
            Err(ConfigError::ParseFile { .. })
        ));
    }

    // ---- INFO notices ----

    #[test]
    fn notices() {
        let _env = EnvGuard::new(&[]);
        for bind in ["0.0.0.0", "192.168.1.10", "::"] {
            let cfg = load(&["--bind", bind]).unwrap();
            assert!(
                cfg.notices()[0].contains("NO inbound authentication"),
                "{bind}"
            );
        }
        assert!(load(&["--bind", "::1"]).unwrap().notices().is_empty());
        let cfg = load(&["--mitm-ca-passphrase", "s3cret"]).unwrap();
        assert!(cfg.passphrase_from_cli);
        assert!(!format!("{cfg:?}").contains("s3cret"));
        assert!(!cfg.summary().contains("s3cret"));
        assert!(cfg
            .notices()
            .iter()
            .any(|n| n.contains("--mitm-ca-passphrase")));
        let cfg = load(&["--socks-block-web"]).unwrap();
        assert!(cfg.socks_block_web);
        assert!(cfg.notices().is_empty());
        // The retired `[mitm] socks_block_web` key is an unknown field.
        let err =
            FileConfig::from_toml_str("[mitm]\nsocks_block_web = true\n", Path::new("x.toml"))
                .unwrap_err()
                .to_string();
        assert!(err.contains("socks_block_web"), "{err}");
        let cfg = load(&["--watch-config"]).unwrap();
        assert!(cfg.notices().iter().any(|n| n.contains("--watch-config")));
    }

    // ---- Blocklist files ----

    const ALLOW_NOTICE: &str = "NOTICE: with --block-list, --allow rules are exceptions to the \
                                blocklists, not an allowlist: every other destination is allowed";

    fn paths(raw: &[&str]) -> Vec<PathBuf> {
        raw.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn block_lists_toml_cli_and_env() {
        let env = EnvGuard::new(&[]);
        assert!(load(&[]).unwrap().block_lists.is_empty());
        let toml = "block_lists = [\"lists/multi.txt\", \"/srv/hosts\"]\n";
        let cfg = from_toml(toml).unwrap();
        assert_eq!(cfg.block_lists, paths(&["lists/multi.txt", "/srv/hosts"]));
        assert!(format!("{cfg:?}").contains("lists/multi.txt"));
        // The deprecated [filter] table does not have the key.
        assert!(matches!(
            from_toml("[filter]\nblock_lists = [\"a.txt\"]\n"),
            Err(ConfigError::ParseFile { .. })
        ));

        // CLI files replace the file's list, as --allow / --block do.
        let file = temp_file(toml);
        let f = file.to_str().unwrap();
        let cfg = load(&[
            "--config",
            f,
            "--block-list",
            "a.txt",
            "--block-list",
            "b.txt",
        ])
        .unwrap();
        assert_eq!(cfg.block_lists, paths(&["a.txt", "b.txt"]));
        drop(env);

        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SWITCH_BLOCK_LIST", "c.txt,/d/e.txt")]);
        let cfg = load(&["--config", f]).unwrap();
        assert_eq!(cfg.block_lists, paths(&["c.txt", "/d/e.txt"]));
        fs::remove_file(file).ok();
    }

    #[test]
    fn at_most_32_block_lists() {
        let _env = EnvGuard::new(&[]);
        let with = |n: usize| Config {
            block_lists: (0..n).map(|i| format!("{i}.txt").into()).collect(),
            ..Config::default()
        };
        with(32).validate().unwrap();
        let err = with(33).validate().unwrap_err();
        assert!(matches!(
            err,
            ConfigError::BlockLists(BlocklistError::TooMany(33))
        ));
        let err = err.to_string();
        assert!(
            err.starts_with("--block-list: ") && err.contains("33") && err.contains("32"),
            "{err}"
        );
    }

    #[test]
    fn allow_rules_are_exceptions_with_block_lists() {
        let _env = EnvGuard::new(&[]);
        let filter = |args: &[&str]| load(args).unwrap().host_filter();
        let allow = ["--allow", "ok.example"];
        let list = ["--block-list", "a.txt"];
        let block = ["--block", "bad.example"];
        assert!(matches!(filter(&allow), Some(HostFilter::Allow(_))));
        assert_eq!(filter(&[allow, list].concat()), None);
        assert!(matches!(
            filter(&[allow, list, block].concat()),
            Some(HostFilter::BlockExcept { .. })
        ));

        let noticed = |args: &[&str]| {
            let notices = load(args).unwrap().notices();
            notices.iter().any(|n| n == ALLOW_NOTICE)
        };
        assert!(noticed(&[allow, list].concat()));
        assert!(!noticed(&allow));
        assert!(!noticed(&list));
        assert!(!noticed(&[allow, block].concat()));
        assert!(!noticed(&[list, block].concat()));
        assert!(!noticed(&[allow, list, block].concat()));
    }

    #[test]
    fn summary_counts_block_lists() {
        let _env = EnvGuard::new(&[]);
        let summary = |args: &[&str]| load(args).unwrap().summary();
        assert!(!summary(&["--block", "bad.example"]).contains("blocklists="));
        let s = summary(&["--block-list", "a.txt,b.txt"]);
        assert!(s.ends_with("config=none blocklists=2"), "{s}");
        let s = summary(&["--block-list", "a.txt", "--block", "bad.example"]);
        assert!(s.ends_with(" filter=block(1) blocklists=1"), "{s}");
    }

    fn rules(raw: &[&str]) -> Vec<FilterRule> {
        raw.iter().map(|r| r.parse().unwrap()).collect()
    }

    #[test]
    fn watch_debounce_is_bounded() {
        let _env = EnvGuard::new(&[]);
        for ok in ["10ms", "300ms", "60s"] {
            assert!(load(&["--watch-debounce", ok]).is_ok(), "{ok}");
        }
        for bad in ["0s", "9ms", "61s", "1h"] {
            assert!(
                CliInput::try_parse_from(["x", "--watch-debounce", bad]).is_err(),
                "{bad}"
            );
            let path = temp_file(&format!("watch_debounce = \"{bad}\"\n"));
            let err = load(&["--config", path.to_str().unwrap()]).unwrap_err();
            assert!(err.to_string().contains("between 10ms and 60s"), "{err}");
            let _ = fs::remove_file(&path);
        }
    }

    #[test]
    fn mitm_insecure_cli_flags() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert!(!cfg.mitm_insecure);
        assert!(cfg.mitm_insecure_hosts.is_empty());

        let cfg = load(&["--mitm-insecure"]).unwrap();
        assert!(cfg.mitm_insecure);

        let cfg = load(&[
            "--mitm-insecure-host",
            "dev.local",
            "--mitm-insecure-host",
            "10.0.0.0/8,*.lab.example",
        ])
        .unwrap();
        assert_eq!(
            cfg.mitm_insecure_hosts,
            vec!["dev.local", "10.0.0.0/8", "*.lab.example"]
        );
        assert!(!cfg.mitm_insecure);
    }

    #[test]
    fn mitm_insecure_env_vars() {
        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SWITCH_MITM_INSECURE", "true"),
            (
                "RUSTY_CONDUIT_SWITCH_MITM_INSECURE_HOST",
                "a.example,192.0.2.7",
            ),
        ]);
        let cfg = load(&[]).unwrap();
        assert!(cfg.mitm_insecure);
        assert_eq!(cfg.mitm_insecure_hosts, vec!["a.example", "192.0.2.7"]);

        // CLI hosts replace the env list.
        let cfg = load(&["--mitm-insecure-host", "cli.example"]).unwrap();
        assert_eq!(cfg.mitm_insecure_hosts, vec!["cli.example"]);
    }

    #[test]
    fn mitm_insecure_toml_and_precedence() {
        let _env = EnvGuard::new(&[]);
        let path = temp_file(
            "[mitm]\ninsecure = true\ninsecure_hosts = [\"file.example\", \"172.16.0.0/12\"]\n",
        );
        let p = path.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert!(cfg.mitm_insecure);
        assert_eq!(
            cfg.mitm_insecure_hosts,
            vec!["file.example", "172.16.0.0/12"]
        );

        // CLI hosts replace the file list, as --allow / --block do.
        let cfg = load(&["--config", p, "--mitm-insecure-host", "cli.example"]).unwrap();
        assert_eq!(cfg.mitm_insecure_hosts, vec!["cli.example"]);
        let _ = fs::remove_file(&path);

        // The command line wins over the file, both ways.
        let path = temp_file("[mitm]\ninsecure = false\n");
        let p = path.to_str().unwrap();
        assert!(!load(&["--config", p]).unwrap().mitm_insecure);
        assert!(
            load(&["--config", p, "--mitm-insecure"])
                .unwrap()
                .mitm_insecure
        );
        let _ = fs::remove_file(&path);
        let path = temp_file("[mitm]\ninsecure = true\n");
        let p = path.to_str().unwrap();
        let off = load(&["--config", p, "--mitm-insecure=false"]).unwrap();
        assert!(!off.mitm_insecure);
        let _ = fs::remove_file(&path);

        let file = FileConfig::from_toml_str("[mitm]\n", Path::new("x.toml")).unwrap();
        assert!(file.mitm.insecure_hosts.is_empty());
        assert_eq!(file.mitm.insecure, None);
    }

    #[test]
    fn fatal_invalid_mitm_insecure_host() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--mitm-insecure-host", "10.0.0.0/99"]).unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidMitmInsecureHost { rule, .. } if rule == "10.0.0.0/99"),
            "{err}"
        );

        let err =
            from_toml("[mitm]\ninsecure_hosts = [\"ok.example\", \"bad host!\"]\n").unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidMitmInsecureHost { rule, .. } if rule == "bad host!"),
            "{err}"
        );
    }

    #[test]
    fn mitm_options_upstream_tls_modes() {
        let cfg = Config::default();
        assert_eq!(
            cfg.mitm_options().upstream_tls,
            UpstreamTlsVerification::Strict
        );
        assert!(cfg.summary().contains("mitm_upstream_tls=strict"));

        let cfg = Config {
            mitm_insecure_hosts: vec!["dev.local".into(), "10.0.0.0/8".into()],
            ..Config::default()
        };
        assert_eq!(
            cfg.mitm_options().upstream_tls,
            UpstreamTlsVerification::AllowInsecureHosts(rules(&["dev.local", "10.0.0.0/8"]))
        );
        assert!(cfg
            .summary()
            .contains("mitm_upstream_tls=insecure_hosts(2)"));

        let cfg = Config {
            mitm_insecure: true,
            mitm_insecure_hosts: vec!["dev.local".into()],
            ..Config::default()
        };
        assert_eq!(
            cfg.mitm_options().upstream_tls,
            UpstreamTlsVerification::InsecureAll
        );
        assert!(cfg.summary().contains("mitm_upstream_tls=insecure_all"));
        assert!(format!("{cfg:?}").contains("mitm_insecure: true"));
    }

    #[test]
    fn mitm_tls_warnings_only_with_mitm_enabled() {
        let mitm = Config {
            mitm_ca_p12: Some(PathBuf::from("/ca.p12")),
            ..Config::default()
        };
        assert!(mitm.mitm_tls_warnings().is_empty());

        let off = Config {
            mitm_insecure: true,
            mitm_insecure_hosts: vec!["a.example".into()],
            ..Config::default()
        };
        assert!(off.mitm_tls_warnings().is_empty());

        let all = Config {
            mitm_insecure: true,
            ..mitm.clone()
        };
        let w = all.mitm_tls_warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].starts_with("WARN: "), "{w:?}");
        assert!(w[0].contains("blind-trust mode (--mitm-insecure)"), "{w:?}");

        let hosts = Config {
            mitm_insecure_hosts: vec!["a.example".into(), "10.0.0.0/8".into()],
            ..mitm
        };
        let w = hosts.mitm_tls_warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("skipped for 2"), "{w:?}");
        assert!(w[0].contains("a.example,10.0.0.0/8"), "{w:?}");
    }

    const UPSTREAM_TLS_WARNING: &str = "WARN: upstream proxy TLS certificate verification";

    /// Two `https` profiles that skip verification, and one that does not.
    const INSECURE_PROFILES: &str = "\
        [profiles.gw_b]\ntype = \"https\"\nhost = \"b.example\"\nport = 443\n\
        tls_insecure_skip_verify = true\n\
        [profiles.gw_a]\ntype = \"https\"\nhost = \"a.example\"\nport = 443\n\
        tls_insecure_skip_verify = true\n\
        [profiles.strict]\ntype = \"https\"\nhost = \"c.example\"\nport = 443\n";

    #[test]
    fn upstream_tls_warnings_list_every_insecure_https_profile() {
        let _env = EnvGuard::new(&[]);
        assert!(Config::default().upstream_tls_warnings().is_empty());
        let strict = INSECURE_PROFILES.replace("= true", "= false");
        assert!(from_toml(&strict)
            .unwrap()
            .upstream_tls_warnings()
            .is_empty());

        // MITM is off: this is about the upstream proxies.
        let w = from_toml(INSECURE_PROFILES)
            .unwrap()
            .upstream_tls_warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].starts_with(UPSTREAM_TLS_WARNING), "{w:?}");
        assert!(w[0].contains("for 2 https profile(s)"), "{w:?}");
        assert!(w[0].ends_with(": gw_a,gw_b"), "{w:?}");
    }

    #[test]
    fn startup_and_validate_show_upstream_tls_warnings() {
        /// A `Write` sink that can be read back.
        #[derive(Clone, Default)]
        struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let _env = EnvGuard::new(&[]);
        let strict = INSECURE_PROFILES.replace("= true", "= false");
        for (toml, count) in [(INSECURE_PROFILES, 1), (strict.as_str(), 0)] {
            let path = temp_file(toml);
            let config = path.to_str().unwrap();

            let (cfg, router) = crate::load_config(cli(&["--config", config])).unwrap();
            let log = Captured::default();
            let logger = crate::logging::Logger::with_writer(LogLevel::Info, Box::new(log.clone()));
            crate::log_startup(&cfg, &router, &logger);
            let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            assert_eq!(log.matches(UPSTREAM_TLS_WARNING).count(), count, "{log}");

            let (mut out, mut err) = (Vec::new(), Vec::new());
            let input = cli(&["--config", config, "validate"]);
            let code = crate::cmd_validate(input, &mut out, &mut err);
            let out = String::from_utf8(out).unwrap();
            assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
            assert_eq!(out.matches(UPSTREAM_TLS_WARNING).count(), count, "{out}");
            fs::remove_file(&path).ok();
        }
    }

    #[test]
    fn error_page_cli_env_toml_and_precedence() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.error_page, None);
        assert!(
            cfg.summary().contains(" error_page=builtin "),
            "{}",
            cfg.summary()
        );
        assert!(cfg.error_page_template().unwrap().is_builtin());

        let cfg = load(&["--error-page", "/cli/page.html"]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/cli/page.html")));
        assert!(cfg.summary().contains(" error_page=/cli/page.html "));
        assert!(format!("{cfg:?}").contains("error_page: Some(\"/cli/page.html\")"));

        let path = temp_file("error_page = \"/file/page.html\"\n");
        let p = path.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/file/page.html")));

        // CLI overrides the file.
        let cfg = load(&["--config", p, "--error-page", "/cli/page.html"]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/cli/page.html")));
        drop(_env);

        // Env overrides the file; CLI overrides env.
        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SWITCH_ERROR_PAGE", "/env/page.html")]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/env/page.html")));
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/env/page.html")));
        let cfg = load(&["--config", p, "--error-page", "/cli/page.html"]).unwrap();
        assert_eq!(cfg.error_page, Some(PathBuf::from("/cli/page.html")));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn error_page_template_loads_file_or_names_missing_path() {
        let _env = EnvGuard::new(&[]);
        let page = temp_file("<h1>{{status}} {{reason}}</h1>");
        let cfg = load(&["--error-page", page.to_str().unwrap()]).unwrap();
        let template = cfg.error_page_template().unwrap();
        assert!(!template.is_builtin());
        assert_eq!(template.as_str(), "<h1>{{status}} {{reason}}</h1>");
        let _ = fs::remove_file(&page);

        let missing = std::env::temp_dir().join("rusty-conduit-switch-no-such-error-page.html");
        let cfg = load(&["--error-page", missing.to_str().unwrap()]).unwrap();
        let err = cfg.error_page_template().unwrap_err();
        assert!(
            err.starts_with(&format!("cannot read --error-page {}", missing.display())),
            "{err}"
        );
    }

    // ---- MITM bypass hosts ----

    #[test]
    fn mitm_bypass_cli_flags_and_env() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[]).unwrap();
        assert!(cfg.mitm_bypass_hosts.is_empty());
        assert!(cfg.mitm_options().bypass_hosts.is_empty());

        let cfg = load(&[
            "--mitm-bypass-host",
            "bank.example",
            "--mitm-bypass-host",
            "10.0.0.0/8,*.pinned.example",
        ])
        .unwrap();
        assert_eq!(
            cfg.mitm_bypass_hosts,
            vec!["bank.example", "10.0.0.0/8", "*.pinned.example"]
        );
        // Independent of the insecure list.
        assert!(cfg.mitm_insecure_hosts.is_empty());
        drop(_env);

        let _env = EnvGuard::new(&[(
            "RUSTY_CONDUIT_SWITCH_MITM_BYPASS_HOST",
            "env.example,192.0.2.7",
        )]);
        let cfg = load(&[]).unwrap();
        assert_eq!(cfg.mitm_bypass_hosts, vec!["env.example", "192.0.2.7"]);
        // CLI hosts replace the env list.
        let cfg = load(&["--mitm-bypass-host", "cli.example"]).unwrap();
        assert_eq!(cfg.mitm_bypass_hosts, vec!["cli.example"]);
    }

    #[test]
    fn mitm_bypass_toml_and_precedence() {
        let _env = EnvGuard::new(&[]);
        let path = temp_file(
            "[mitm]\nbypass_hosts = [\"file.example\", \"*.bank.example\", \"172.16.0.0/12\"]\n",
        );
        let p = path.to_str().unwrap();
        let cfg = load(&["--config", p]).unwrap();
        assert_eq!(
            cfg.mitm_bypass_hosts,
            vec!["file.example", "*.bank.example", "172.16.0.0/12"]
        );

        // A non-empty CLI list replaces the file list.
        let cfg = load(&["--config", p, "--mitm-bypass-host", "cli.example"]).unwrap();
        assert_eq!(cfg.mitm_bypass_hosts, vec!["cli.example"]);
        let _ = fs::remove_file(&path);

        let file = FileConfig::from_toml_str("[mitm]\n", Path::new("x.toml")).unwrap();
        assert!(file.mitm.bypass_hosts.is_empty());
    }

    #[test]
    fn mitm_bypass_invalid_rule_is_fatal() {
        let _env = EnvGuard::new(&[]);
        let err = load(&["--mitm-bypass-host", "10.0.0.0/99"]).unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidMitmBypassHost { rule, .. } if rule == "10.0.0.0/99"),
            "{err}"
        );
        assert!(err.to_string().contains("--mitm-bypass-host"), "{err}");

        let err =
            from_toml("[mitm]\nbypass_hosts = [\"ok.example\", \"bad host!\"]\n").unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidMitmBypassHost { rule, .. } if rule == "bad host!"),
            "{err}"
        );
    }

    #[test]
    fn mitm_bypass_options_summary_and_debug() {
        let cfg = Config::default();
        assert!(cfg.summary().contains("mitm_bypass_hosts=0"));

        let cfg = Config {
            mitm_bypass_hosts: vec!["bank.example".into(), "10.0.0.0/8".into()],
            ..Config::default()
        };
        assert_eq!(
            cfg.mitm_options().bypass_hosts,
            rules(&["bank.example", "10.0.0.0/8"])
        );
        assert!(
            cfg.summary().contains("mitm_bypass_hosts=2"),
            "{}",
            cfg.summary()
        );
        assert!(format!("{cfg:?}").contains("mitm_bypass_hosts: [\"bank.example\""));

        assert!(cfg.mitm_bypass_matches("bank.example"));
        assert!(cfg.mitm_bypass_matches("10.2.3.4"));
        assert!(!cfg.mitm_bypass_matches("other.example"));
        assert!(!cfg.mitm_bypass_matches("192.0.2.1"));

        let cfg = Config {
            mitm_bypass_hosts: vec!["*.bank.example".into(), "2001:db8::/32".into()],
            ..Config::default()
        };
        assert!(cfg.mitm_bypass_matches("www.bank.example"));
        assert!(cfg.mitm_bypass_matches("[2001:db8::1]"));
        assert!(!cfg.mitm_bypass_matches("[2001:db9::1]"));
    }

    #[test]
    fn routing_rule_bypass_mitm_toml() {
        let _env = EnvGuard::new(&[]);
        let cfg = from_toml(
            "[[routing.rules]]\nhost = \"bank.example\"\ntarget = \"direct\"\nbypass_mitm = true\n\
             [[routing.rules]]\nhost = \"other.example\"\ntarget = \"direct\"\n",
        )
        .unwrap();
        assert!(cfg.routing.rules[0].bypass_mitm);
        // Off by default.
        assert!(!cfg.routing.rules[1].bypass_mitm);
    }

    // ---- --version ----

    #[test]
    fn app_version_is_release_tag_or_dev() {
        let v = app_version();
        match option_env!("CONDUIT_RELEASE_VERSION") {
            Some(tag) if !tag.is_empty() => assert_eq!(v, tag),
            _ => assert_eq!(v, concat!(env!("CARGO_PKG_VERSION"), "-dev")),
        }
        assert!(!v.starts_with('v'), "{v}");

        let err = CliInput::try_parse_from(["rusty-conduit-switch", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(err.to_string().trim(), format!("rusty-conduit-switch {v}"));
    }

    #[test]
    fn file_config_debug_hides_the_ca_passphrase() {
        let file = FileConfig::from_toml_str(
            "[mitm]\nca_passphrase = \"file-canary-secret\"\n",
            Path::new("x.toml"),
        )
        .unwrap();
        let rendered = format!("{file:?}");
        assert!(!rendered.contains("file-canary-secret"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }

    // ---- Bounded file reads ----

    /// A file of `len` bytes that starts with `head`; the rest is a hole that reads as zeros.
    fn sized_file(head: &str, len: usize) -> PathBuf {
        let path = temp_file(head);
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(len as u64).unwrap();
        path
    }

    /// What no file setting may accept, each with its error. Blocks or never ends without the
    /// checks in `read_bounded`.
    fn special_files() -> Vec<(PathBuf, &'static str)> {
        let mut out = vec![(std::env::temp_dir(), "not a regular file")];
        if cfg!(unix) {
            out.push(("/dev/zero".into(), "not a regular file"));
        }
        out
    }

    #[test]
    fn read_bounded_accepts_up_to_the_limit_without_reallocating() {
        let path = sized_file("x", 1024);
        let bytes = read_bounded(&path, 1024).unwrap();
        assert_eq!((bytes.len(), bytes[0]), (1024, b'x'));
        assert!(bytes.capacity() > 1024, "allocated once, for the limit");
        let err = read_bounded(&path, 1023).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        fs::remove_file(path).ok();
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_does_not_block_on_a_fifo() {
        use std::os::unix::ffi::OsStrExt;
        let path = temp_file("");
        fs::remove_file(&path).unwrap();
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a valid NUL-terminated path for the whole call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let err = read_bounded(&path, 1024).unwrap_err();
        assert_eq!(err.to_string(), "not a regular file");
        fs::remove_file(path).ok();
    }

    #[test]
    fn config_file_must_be_a_regular_file_of_at_most_4_mib() {
        // A comment up to exactly the limit still loads.
        let fits = temp_file(&format!("#{}", "x".repeat(MAX_CONFIG_FILE_SIZE - 1)));
        assert_eq!(FileConfig::load(&fits).unwrap(), FileConfig::default());

        let huge = sized_file("http_port = 1\n", MAX_CONFIG_FILE_SIZE + 1);
        let mut bad = special_files();
        bad.push((huge.clone(), "file is larger than 4096 KiB"));
        for (path, problem) in bad {
            let err = FileConfig::load(&path).unwrap_err();
            assert!(matches!(err, ConfigError::ReadFile { .. }), "{err:?}");
            assert_eq!(
                err.to_string(),
                format!("failed to read config file {}: {problem}", path.display())
            );
        }
        fs::remove_file(fits).ok();
        fs::remove_file(huge).ok();
    }

    const CANARY: &str = "canary-secret";

    /// [`special_files`] and files that no secret setting may accept but that hold `CANARY`,
    /// which no error may show.
    fn bad_secret_files() -> Vec<(PathBuf, &'static str)> {
        let binary = temp_file("");
        fs::write(&binary, [CANARY.as_bytes(), b"\xff"].concat()).unwrap();
        let mut out = special_files();
        out.push((
            sized_file(CANARY, MAX_SECRET_FILE_SIZE + 1),
            "file is larger than 64 KiB",
        ));
        out.push((binary, "stream did not contain valid UTF-8"));
        out
    }

    /// Removes a file of [`bad_secret_files`], but never a special one: as root, that would
    /// delete `/dev/zero`.
    fn remove_temp(path: &Path) {
        if path.is_file() {
            fs::remove_file(path).ok();
        }
    }

    #[test]
    fn password_files_are_resolved_within_bounds() {
        let mut input = RoutingInput::default();
        let mut p = ProfileConfig::of_kind(ProfileType::Http);
        p.password_env = Some("E".into());
        input.profiles.insert("env".into(), p.clone());
        p.password_env = None;
        for (text, password) in [
            ("canary-secret\r\n", CANARY),
            ("canary-secret\n\n", "canary-secret\n"),
            (" canary-secret", " canary-secret"),
        ] {
            let path = temp_file(text);
            p.password_file = Some(path.clone());
            input.profiles.insert("file".into(), p.clone());
            resolve_password_files(&mut input).unwrap();
            let resolved = &input.profiles["file"];
            assert_eq!(resolved.password.as_deref(), Some(password));
            assert_eq!(resolved.password_file, None);
            assert!(!format!("{input:?}").contains(CANARY), "Debug must redact");
            fs::remove_file(path).ok();
        }
        // Other sources are left to the engine.
        assert_eq!(input.profiles["env"].password_env.as_deref(), Some("E"));
        assert_eq!(input.profiles["env"].password, None);

        for (path, problem) in bad_secret_files() {
            p.password_file = Some(path.clone());
            input.profiles.insert("file".into(), p.clone());
            let err = resolve_password_files(&mut input).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "profile `file`: failed to resolve password: password file {}: {problem}",
                    path.display()
                )
            );
            assert!(!format!("{err:?}").contains(CANARY));
            remove_temp(&path);
        }
    }

    #[test]
    fn mitm_passphrase_file_is_resolved_within_bounds() {
        let good = temp_file("canary-secret\n");
        let mut cfg = Config {
            mitm_ca_p12: Some("/ca.p12".into()),
            mitm_ca_passphrase_file: Some(good.clone()),
            ..Config::default()
        };
        let options = cfg.resolved_mitm_options().unwrap();
        assert_eq!(options.passphrase.as_deref(), Some(CANARY));
        assert_eq!(options.passphrase_file, None);
        assert!(!format!("{options:?}").contains(CANARY));
        fs::remove_file(good).ok();

        for (path, problem) in bad_secret_files() {
            cfg.mitm_ca_passphrase_file = Some(path.clone());
            let err = cfg.resolved_mitm_options().unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "failed to read passphrase file {}: {problem}",
                    path.display()
                )
            );
            assert!(!format!("{err:?}").contains(CANARY));
            remove_temp(&path);
        }

        // An inline passphrase is kept, and nothing is read while MITM is off.
        cfg.mitm_ca_passphrase_file = None;
        cfg.mitm_ca_passphrase = Some("inline".into());
        let options = cfg.resolved_mitm_options().unwrap();
        assert_eq!(options.passphrase.as_deref(), Some("inline"));
        let off = Config {
            mitm_ca_passphrase_file: Some("/definitely/not/here".into()),
            ..Config::default()
        };
        assert!(off.resolved_mitm_options().is_ok());
    }

    // ---- Inbound authentication, --block-private, and secrets ----

    #[test]
    fn auth_precedence_cli_over_env_over_toml() {
        let path = temp_file("[auth]\nusername = \"file\"\npassword_file = \"/file/pw\"\n");
        let config = ["--config", path.to_str().unwrap()];
        let env = EnvGuard::new(&[]);
        assert!(!load(&[]).unwrap().auth.enabled());
        let auth = load(&config).unwrap().auth;
        assert_eq!(auth.username.as_deref(), Some("file"));
        assert_eq!(auth.password_file, Some("/file/pw".into()));
        drop(env);

        let _env = EnvGuard::new(&[
            ("RUSTY_CONDUIT_SWITCH_AUTH_USER", "env"),
            ("RUSTY_CONDUIT_SWITCH_AUTH_PASSWORD", CANARY),
        ]);
        let cfg = load(&config).unwrap();
        assert_eq!(cfg.auth.username.as_deref(), Some("env"));
        assert!(cfg.auth.password.is_some() && cfg.auth.password_file.is_none());
        assert!(cfg
            .auth
            .resolve()
            .unwrap()
            .unwrap()
            .verify(b"env", CANARY.as_bytes()));
        // A password in the environment is not reported.
        assert!(cfg.inline_secret_warnings().is_empty());
        let cfg = load(&["--auth-user", "cli"]).unwrap();
        assert_eq!(cfg.auth.username.as_deref(), Some("cli"));
        fs::remove_file(path).ok();
    }

    #[test]
    fn half_an_auth_configuration_is_fatal() {
        let _env = EnvGuard::new(&[]);
        for args in [
            &["--auth-user", "alice"][..],
            &["--auth-password", CANARY],
            &["--auth-password-file", "/pw"],
            &[
                "--auth-user",
                "a",
                "--auth-password",
                CANARY,
                "--auth-password-file",
                "/pw",
            ],
        ] {
            let err = load(args).unwrap_err();
            assert!(matches!(err, ConfigError::Auth(_)), "{err:?}");
            assert!(!format!("{err:?} {err}").contains(CANARY));
        }
    }

    #[test]
    fn the_inbound_password_is_never_shown() {
        let _env = EnvGuard::new(&[]);
        let args = ["--auth-user", "alice", "--auth-password", CANARY];
        let input = cli(&args);
        assert!(!format!("{input:?}").contains(CANARY));
        let cfg = load(&args).unwrap();
        let shown = format!(
            "{cfg:?} {} {:?} {:?}",
            cfg.summary(),
            cfg.notices(),
            cfg.inline_secret_warnings()
        );
        assert!(!shown.contains(CANARY), "{shown}");
        assert!(cfg.summary().contains(" auth=on "), "{}", cfg.summary());
        assert!(load(&[]).unwrap().summary().contains(" auth=off "));

        let text = format!("[auth]\nusername = \"a\"\npassword = \"{CANARY}\"\n");
        let file = FileConfig::from_toml_str(&text, Path::new("x.toml")).unwrap();
        assert!(!format!("{file:?}").contains(CANARY));
    }

    #[test]
    fn non_loopback_notice_depends_on_authentication() {
        let _env = EnvGuard::new(&[]);
        let args = [
            "--bind",
            "0.0.0.0",
            "--auth-user",
            "a",
            "--auth-password-file",
            "/pw",
        ];
        let notices = load(&args).unwrap().notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("in clear text"), "{notices:?}");
        assert!(
            !notices[0].contains("NO inbound authentication"),
            "{notices:?}"
        );
    }

    #[test]
    fn block_private_adds_block_rules() {
        let env = EnvGuard::new(&[]);
        assert!(!load(&[]).unwrap().block_private);
        let private = private_network_rules();
        let cfg = load(&["--block-private"]).unwrap();
        assert_eq!(cfg.host_filter(), Some(HostFilter::Block(private.clone())));
        assert!(cfg.notices().is_empty());

        let cfg = load(&["--block-private", "--block", "a.test"]).unwrap();
        let block = [rules(&["a.test"]), private.clone()].concat();
        assert_eq!(cfg.host_filter(), Some(HostFilter::Block(block)));

        // `--allow` holds exceptions, as next to `--block`, and a notice says so.
        for extra in [&[][..], &["--block-list", "/x.txt"]] {
            let args = [&["--block-private", "--allow", "10.0.0.5"], extra].concat();
            let cfg = load(&args).unwrap();
            let expected = HostFilter::BlockExcept {
                block: private.clone(),
                allow: rules(&["10.0.0.5"]),
            };
            assert_eq!(cfg.host_filter(), Some(expected));
            let notices = cfg.notices();
            assert_eq!(notices.len(), 1, "{notices:?}");
            assert!(notices[0].contains("with --block-private, --allow rules are exceptions"));
        }

        let path = temp_file("block_private = true\n");
        let config = ["--config", path.to_str().unwrap()];
        assert!(load(&config).unwrap().block_private);
        fs::write(&path, "block_private = false\n").unwrap();
        assert!(!load(&config).unwrap().block_private);
        assert!(
            load(&[&config[..], &["--block-private"]].concat())
                .unwrap()
                .block_private
        );
        fs::remove_file(path).ok();
        drop(env);

        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SWITCH_BLOCK_PRIVATE", "true")]);
        assert!(load(&[]).unwrap().block_private);
    }

    #[test]
    fn allow_missing_block_list_flag_env_and_toml() {
        let env = EnvGuard::new(&[]);
        assert!(!load(&[]).unwrap().allow_missing_block_list);
        assert!(
            load(&["--allow-missing-block-list"])
                .unwrap()
                .allow_missing_block_list
        );
        let path = temp_file("allow_missing_block_list = true\n");
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert!(cfg.allow_missing_block_list);
        fs::remove_file(path).ok();

        let args = [
            "--allow-missing-block-list",
            "--block-list",
            "/x",
            "--allow",
            "a.test",
        ];
        let notices = load(&args).unwrap().notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(
            notices[0].contains("they stay an allowlist until"),
            "{notices:?}"
        );
        drop(env);

        let _env = EnvGuard::new(&[("RUSTY_CONDUIT_SWITCH_ALLOW_MISSING_BLOCK_LIST", "1")]);
        assert!(load(&[]).unwrap().allow_missing_block_list);
    }

    #[test]
    fn inline_secrets_are_reported_with_their_place() {
        let _env = EnvGuard::new(&[]);
        let cfg = load(&[
            "--auth-user",
            "a",
            "--auth-password",
            CANARY,
            "--mitm-ca-passphrase",
            CANARY,
        ])
        .unwrap();
        let expect = |place: &str| {
            ["auth.password", "mitm.ca_passphrase"]
                .map(|key| format!("WARN: {}", inline_secret_warning(place, key)))
        };
        assert_eq!(cfg.inline_secret_warnings(), expect("the command line"));

        let path = temp_file(&format!(
            "[auth]\nusername = \"a\"\npassword = \"{CANARY}\"\n\
             [mitm]\nca_passphrase = \"{CANARY}\"\n"
        ));
        let cfg = load(&["--config", path.to_str().unwrap()]).unwrap();
        assert_eq!(cfg.inline_secret_warnings(), expect("the config file"));
        fs::remove_file(path).ok();

        let cfg = from_toml(&format!(
            "[profiles.corp]\ntype = \"http\"\nhost = \"10.0.0.2\"\nport = 3128\n\
             username = \"u\"\npassword = \"{CANARY}\"\n"
        ))
        .unwrap();
        let expected = inline_secret_warning("the config file", "profiles.corp.password");
        assert_eq!(cfg.inline_secret_warnings(), [format!("WARN: {expected}")]);
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_open_to_others_are_reported() {
        use std::os::unix::fs::PermissionsExt;
        let file = || temp_file("http_port = 3128\n");
        let paths = [file(), file(), file(), file(), file(), file()];
        let [config, password, passphrase, key, p12, upstream] = paths.clone();
        let chmod = |mode| {
            for path in &paths {
                fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            }
        };
        let mut cfg = Config {
            config_path: Some(config),
            mitm_ca_passphrase_file: Some(passphrase),
            mitm_ca_key: Some(key),
            mitm_ca_p12: Some(p12),
            file_secrets: vec!["auth.password".into()],
            ..Config::default()
        };
        cfg.auth.password_file = Some(password);
        let mut corp = ProfileConfig::of_kind(ProfileType::Http);
        corp.password_file = Some(upstream);
        cfg.profiles.insert("corp".into(), corp);
        let labels = [
            "--config",
            "auth.password_file",
            "mitm.ca_passphrase_file",
            "mitm.ca_key",
            "mitm.ca_p12",
            "profiles.corp.password_file",
        ];

        chmod(0o640);
        let warnings = cfg.secret_file_warnings();
        assert_eq!(warnings.len(), labels.len(), "{warnings:?}");
        for ((warning, label), path) in warnings.iter().zip(labels).zip(&paths) {
            let start = format!("WARN: {label} {} is accessible", path.display());
            assert!(warning.starts_with(&start), "{warning}");
        }
        // Without a secret in it, the config file may be open.
        cfg.file_secrets.clear();
        assert_eq!(cfg.secret_file_warnings(), warnings[1..]);

        chmod(0o600);
        cfg.file_secrets = vec!["auth.password".into()];
        assert!(cfg.secret_file_warnings().is_empty());
        for path in &paths {
            fs::remove_file(path).ok();
        }
    }
}
