//! Atomic hot-reload engine.
//!
//! All hot-reloadable state — the compiled router, the ProfileRegistry of upstream
//! dialers, the global HostFilter, `connect_timeout`, keepalive, and a
//! `config_generation` counter — lives in one immutable [`RuntimeConfig`] stored inside an
//! `ArcSwap` ([`SharedRuntime`]). Every accepted connection (and every decrypted MITM
//! request when URL rules are configured) takes one lock-free snapshot with `load()` and
//! keeps it for its lifetime, so in-flight tunnels are never disturbed by a reload while new
//! connections immediately see the new tables.
//!
//! Reload triggers ([`Reloader`]):
//! 1. `SIGHUP` on Unix whenever `--config` is set ([`Reloader::spawn_sighup`]).
//! 2. `--watch-config` ([`Reloader::spawn_watcher`]): the `notify` crate watches the
//!    *parent directory* of `--config` (so atomic rename-over-file saves are seen), events
//!    are filtered to the target file name and debounced by `--watch-debounce`. Changes that
//!    never pause that long still reload, after ten times the debounce (at least 1 second).
//!
//! Validate-before-swap ([`Reloader::reload_once`]): the TOML file is re-read, the startup
//! CLI/env overrides are re-applied ([`Config::merge`] with the original [`CliInput`]),
//! non-reloadable fields are pinned to their running values (and reported once with an
//! `INFO` notice), and the result is fully validated — including self-loop detection
//! against the active listener addresses — and compiled. Any error is logged at `ERROR` and
//! the previous snapshot stays active; on success the new snapshot is stored atomically with
//! `config_generation + 1`.
//!
//! Blocklist files (`block_lists`) are reloadable. With the same paths, a reload keeps the
//! loaded lists and re-reads changed files at once; with other paths, it loads the new files
//! and the old ones are dropped with the old configuration. If any file of a changed
//! `block_lists` cannot be used (missing, unreadable, too large, or without entries), the
//! reload is rejected: an empty list would block nothing, and would still turn an `allow`
//! allowlist into mere exceptions. With `allow_missing_block_list`, the reload goes ahead as
//! startup does, and `allow` stays an allowlist until a reload finds every file usable.
//!
//! Inbound authentication (`[auth]`) is not reloadable: the listeners keep the credentials they
//! started with. The dialer options given to [`Reloader::new`] are reused for every snapshot, so
//! a self-loop guard in them keeps covering the bound listeners.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::{resolve_password_files, CliInput, Config, ConfigError, FileConfig};
use crate::logging::Logger;
use crate::upstream::DialerOptions;
use rusty_conduit_engine::cli_support::blocklists::{
    check_files, BlocklistFiles, BlocklistLoadError, REFRESH_INTERVAL,
};

// E2: the routing/upstream snapshot type (`RuntimeConfig` == engine `RoutingState`) and its
// setup error now live in `rusty-conduit-engine`; the switch re-exports the aliases so the
// reload engine keeps referring to `RuntimeConfig` / `SharedRuntime` unchanged.
use rusty_conduit_engine::routing::RoutingState;
pub use rusty_conduit_engine::routing::{RoutingSetupError, RuntimeConfig, SharedRuntime};

// ---------------------------------------------------------------------------
// Non-reloadable fields
// ---------------------------------------------------------------------------

/// Names of the non-reloadable fields whose values differ between `active` and `new`
/// (`bind`, `http_port`, `socks_port`, `auth`, `max_connections`, `watch_*`, `mitm.*`,
/// `socks_block_web`, `error_page`, `logging.*`).
pub fn non_reloadable_changes(active: &Config, new: &Config) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut check = |changed: bool, name: &'static str| {
        if changed {
            out.push(name);
        }
    };
    check(active.bind != new.bind, "bind");
    check(active.http_port != new.http_port, "http_port");
    check(active.socks_port != new.socks_port, "socks_port");
    check(active.auth != new.auth, "auth");
    check(
        active.max_connections != new.max_connections,
        "max_connections",
    );
    check(active.watch_config != new.watch_config, "watch_config");
    check(
        active.watch_debounce != new.watch_debounce,
        "watch_debounce",
    );
    check(active.mitm_ca_cert != new.mitm_ca_cert, "mitm.ca_cert");
    check(active.mitm_ca_key != new.mitm_ca_key, "mitm.ca_key");
    check(active.mitm_ca_p12 != new.mitm_ca_p12, "mitm.ca_p12");
    check(
        active.mitm_ca_passphrase != new.mitm_ca_passphrase,
        "mitm.ca_passphrase",
    );
    check(
        active.mitm_ca_passphrase_file != new.mitm_ca_passphrase_file,
        "mitm.ca_passphrase_file",
    );
    check(active.mitm_cert_ttl != new.mitm_cert_ttl, "mitm.cert_ttl");
    check(
        active.mitm_cert_cache_max != new.mitm_cert_cache_max,
        "mitm.cert_cache_max_entries",
    );
    check(
        active.mitm_insecure_hosts != new.mitm_insecure_hosts,
        "mitm.insecure_hosts",
    );
    check(
        active.mitm_bypass_hosts != new.mitm_bypass_hosts,
        "mitm.bypass_hosts",
    );
    check(active.mitm_insecure != new.mitm_insecure, "mitm.insecure");
    check(
        active.socks_block_web != new.socks_block_web,
        "socks_block_web",
    );
    check(active.error_page != new.error_page, "error_page");
    check(active.log_level != new.log_level, "logging.level");
    check(active.log_format != new.log_format, "logging.format");
    check(
        active.http_access_log != new.http_access_log,
        "logging.http_access_log",
    );
    check(active.socks_log != new.socks_log, "logging.socks_log");
    out
}

/// `new` with every non-reloadable field pinned to its running value in `active`, so that
/// validation (including self-loop detection) runs against the listeners actually bound.
pub fn pin_non_reloadable(active: &Config, new: Config) -> Config {
    Config {
        config_path: active.config_path.clone(),
        watch_config: active.watch_config,
        watch_debounce: active.watch_debounce,
        bind: active.bind,
        http_port: active.http_port,
        socks_port: active.socks_port,
        auth: active.auth.clone(),
        max_connections: active.max_connections,
        mitm_ca_cert: active.mitm_ca_cert.clone(),
        mitm_ca_key: active.mitm_ca_key.clone(),
        mitm_ca_p12: active.mitm_ca_p12.clone(),
        mitm_ca_passphrase: active.mitm_ca_passphrase.clone(),
        mitm_ca_passphrase_file: active.mitm_ca_passphrase_file.clone(),
        mitm_cert_ttl: active.mitm_cert_ttl,
        mitm_cert_cache_max: active.mitm_cert_cache_max,
        mitm_insecure_hosts: active.mitm_insecure_hosts.clone(),
        mitm_bypass_hosts: active.mitm_bypass_hosts.clone(),
        mitm_insecure: active.mitm_insecure,
        socks_block_web: active.socks_block_web,
        error_page: active.error_page.clone(),
        log_level: active.log_level,
        log_format: active.log_format,
        http_access_log: active.http_access_log.clone(),
        socks_log: active.socks_log.clone(),
        passphrase_from_cli: active.passphrase_from_cli,
        auth_password_from_cli: active.auth_password_from_cli,
        ..new
    }
}

/// The startup warnings about exposed secrets, which a reload can change: the config file may now
/// hold a passphrase.
fn secret_warnings(cfg: &Config) -> Vec<String> {
    let mut out = cfg.inline_secret_warnings();
    out.extend(cfg.secret_file_warnings());
    out
}

// ---------------------------------------------------------------------------
// Reloader
// ---------------------------------------------------------------------------

/// What caused a reload attempt (shown in log messages).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadTrigger {
    /// `SIGHUP` (Unix).
    Signal,
    /// `--watch-config` file watcher.
    Watch,
    /// Explicit API call.
    Manual,
}

impl fmt::Display for ReloadTrigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Signal => "SIGHUP",
            Self::Watch => "file watcher",
            Self::Manual => "request",
        })
    }
}

/// Why a reload was rejected (the previous snapshot stays active).
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    #[error("no --config file to reload")]
    NoConfigPath,
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Routing(#[from] RoutingSetupError),
    /// Files of a changed `block_lists` that cannot be used, one message per file.
    #[error("{}", .0.join("; "))]
    BlockListFiles(Vec<String>),
}

impl From<BlocklistLoadError> for ReloadError {
    fn from(err: BlocklistLoadError) -> Self {
        match err {
            BlocklistLoadError::Lists(e) => ConfigError::BlockLists(e).into(),
            BlocklistLoadError::Files(problems) => Self::BlockListFiles(problems),
            other => Self::BlockListFiles(vec![other.to_string()]),
        }
    }
}

/// Result of a successful reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadSummary {
    /// Generation of the newly stored snapshot.
    pub generation: u64,
    /// Profiles in the new configuration (built-ins included).
    pub profiles: usize,
    /// Routing rules in the new configuration.
    pub rules: usize,
    /// Non-reloadable fields that changed on disk and were ignored until restart.
    pub ignored: Vec<&'static str>,
}

/// What the active snapshot was built from.
struct Active {
    cfg: Config,
    /// The loaded `cfg.block_lists`. Their refresh task ends when the last `Arc` is gone.
    block_lists: Option<Arc<BlocklistFiles>>,
}

/// Re-reads `--config`, validates, and atomically swaps the [`SharedRuntime`].
pub struct Reloader {
    shared: SharedRuntime,
    path: Option<PathBuf>,
    cli: CliInput,
    opts: DialerOptions,
    logger: Logger,
    /// The configuration behind the active snapshot; the lock also serialises reloads.
    active: Mutex<Active>,
}

impl fmt::Debug for Reloader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reloader")
            .field("path", &self.path)
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl Reloader {
    /// A reloader for the running `active` configuration (which produced the current
    /// snapshot in `shared`). `cli` is the startup CLI/env input, re-applied over the file
    /// on every reload; `opts` are the base dialer options used at startup. `block_lists` are
    /// the loaded files of `active` (see [`crate::load_block_lists`]); their refresh task ends
    /// with this reloader unless the caller keeps another `Arc`.
    pub fn new(
        shared: SharedRuntime,
        cli: CliInput,
        active: Config,
        block_lists: Option<Arc<BlocklistFiles>>,
        opts: DialerOptions,
        logger: Logger,
    ) -> Self {
        Self {
            shared,
            path: active.config_path.clone(),
            cli,
            opts,
            logger,
            active: Mutex::new(Active {
                cfg: active,
                block_lists,
            }),
        }
    }

    /// The shared runtime handle this reloader swaps.
    pub fn shared(&self) -> &SharedRuntime {
        &self.shared
    }

    /// The config file being reloaded, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Generation of the active snapshot.
    pub fn generation(&self) -> u64 {
        self.shared.load().config_generation
    }

    /// Re-read, validate, compile, and (only on success) atomically swap the runtime
    /// configuration. Logs an `INFO` summary (and an `INFO` notice for ignored
    /// non-reloadable changes) on success, or an `ERROR` on failure, in which case the
    /// previous snapshot stays active.
    pub fn reload_once(&self, trigger: ReloadTrigger) -> Result<ReloadSummary, ReloadError> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        match self.prepare(&active) {
            Ok((next, runtime, ignored)) => {
                let previous = self.shared.load();
                let generation = previous.config_generation + 1;
                // Carry the live traffic counters across the swap, dropping those of rules and
                // profiles this configuration no longer has.
                let runtime = runtime
                    .with_generation(generation)
                    .with_counters_from(&previous);
                drop(previous);
                let summary = ReloadSummary {
                    generation,
                    profiles: next.cfg.profiles_with_builtins().len(),
                    rules: next.cfg.routing.rule_count(),
                    ignored,
                };
                self.shared.store(Arc::new(runtime));
                // For example, a first blocklist file turns an allowlist into exceptions.
                let known_notices = active.cfg.notices();
                let known_tls = active.cfg.upstream_tls_warnings();
                let known_secrets = secret_warnings(&active.cfg);
                let same_lists = active.cfg.block_lists == next.cfg.block_lists;
                *active = next;
                if let Some(files) = &active.block_lists {
                    if same_lists {
                        files.refresh(&self.logger);
                    } else if tokio::runtime::Handle::try_current().is_ok() {
                        files.spawn_refresh(REFRESH_INTERVAL, self.logger.clone());
                    }
                }
                if !summary.ignored.is_empty() {
                    self.logger.info(format!(
                        "config reload: changes to non-reloadable fields ignored until restart: {}",
                        summary.ignored.join(", ")
                    ));
                }
                for notice in active.cfg.notices() {
                    if !known_notices.contains(&notice) {
                        self.logger.info(notice);
                    }
                }
                // At ERROR, as at startup. MITM settings need a restart, so only profiles count.
                for warning in active.cfg.upstream_tls_warnings() {
                    if !known_tls.contains(&warning) {
                        self.logger.error(warning);
                    }
                }
                for warning in secret_warnings(&active.cfg) {
                    if !known_secrets.contains(&warning) {
                        self.logger.info(warning);
                    }
                }
                self.logger.info(format!(
                    "config reloaded generation={} profiles={} rules={} ({trigger})",
                    summary.generation, summary.profiles, summary.rules
                ));
                Ok(summary)
            }
            Err(e) => {
                self.logger.error(format!(
                    "config reload ({trigger}) failed, keeping generation={}: {e}",
                    self.shared.load().config_generation
                ));
                Err(e)
            }
        }
    }

    /// Steps 1-3 of validate-before-swap: everything except the store.
    fn prepare(
        &self,
        active: &Active,
    ) -> Result<(Active, RuntimeConfig, Vec<&'static str>), ReloadError> {
        let path = self.path.as_ref().ok_or(ReloadError::NoConfigPath)?;
        let file = FileConfig::load(path)?;
        let merged = Config::merge(self.cli.clone(), Some(file))?;
        let ignored = non_reloadable_changes(&active.cfg, &merged);
        let cfg = pin_non_reloadable(&active.cfg, merged);
        let block_lists = if cfg.block_lists == active.cfg.block_lists {
            // Files may be missing since the start (`allow_missing_block_list`). The filter
            // depends on that, so look for them before it is built.
            if let Some(files) = active.block_lists.as_ref().filter(|f| !f.all_loaded()) {
                files.refresh(&self.logger);
                if !cfg.allow_missing_block_list && !files.all_loaded() {
                    return Err(ReloadError::BlockListFiles(check_files(&cfg.block_lists)));
                }
            }
            active.block_lists.clone()
        } else {
            crate::load_block_lists(&cfg, &self.logger)?
        };
        let mut input = cfg.routing_input_with(block_lists.as_deref());
        let router = cfg.compile_with(&input)?;
        resolve_password_files(&mut input)?;
        let runtime = RoutingState::from_router(router, &input, self.opts.clone())?;
        Ok((Active { cfg, block_lists }, runtime, ignored))
    }

    /// Run [`Reloader::reload_once`] on the blocking pool (it reads files and compiles).
    async fn reload_blocking(self: &Arc<Self>, trigger: ReloadTrigger) {
        let this = Arc::clone(self);
        if let Err(e) =
            tokio::task::spawn_blocking(move || this.reload_once(trigger).map(|_| ())).await
        {
            self.logger.error(format!("config reload task failed: {e}"));
        }
    }

    /// Reload on every `SIGHUP` until `shutdown` is cancelled. Returns `None` (after
    /// logging) when there is no `--config` or the handler cannot be installed.
    #[cfg(unix)]
    pub fn spawn_sighup(self: &Arc<Self>, shutdown: CancellationToken) -> Option<JoinHandle<()>> {
        use tokio::signal::unix::{signal, SignalKind};
        self.path.as_ref()?;
        let mut sig = match signal(SignalKind::hangup()) {
            Ok(s) => s,
            Err(e) => {
                self.logger
                    .error(format!("failed to listen for SIGHUP: {e}"));
                return None;
            }
        };
        let this = Arc::clone(self);
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    got = sig.recv() => {
                        if got.is_none() {
                            break;
                        }
                        this.logger.info("received SIGHUP: reloading configuration");
                        this.reload_blocking(ReloadTrigger::Signal).await;
                    }
                }
            }
        }))
    }

    /// Watch the parent directory of `--config` and reload `debounce` after the last change
    /// to the config file, until `shutdown` is cancelled. Under continuous changes, reload ten
    /// times `debounce` (at least 1 second) after the first one.
    pub fn spawn_watcher(
        self: &Arc<Self>,
        debounce: Duration,
        shutdown: CancellationToken,
    ) -> Result<JoinHandle<()>, WatchError> {
        use notify::{RecursiveMode, Watcher};

        let path = self.path.clone().ok_or(WatchError::NoConfigPath)?;
        let name = path
            .file_name()
            .map(OsString::from)
            .ok_or_else(|| WatchError::BadPath(path.clone()))?;
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        // One slot is enough: a waiting event already stands for every later one.
        let (tx, mut rx) = mpsc::channel::<()>(1);
        let filter_name = name.clone();
        let mut watcher =
            notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                if let Ok(event) = res {
                    if is_relevant(&event, &filter_name) {
                        let _ = tx.try_send(());
                    }
                }
            })?;
        watcher.watch(&dir, RecursiveMode::NonRecursive)?;
        self.logger.info(format!(
            "watching {} for changes (debounce {})",
            path.display(),
            humantime::format_duration(debounce)
        ));
        let max_wait = debounce.saturating_mul(10).max(Duration::from_secs(1));
        let this = Arc::clone(self);
        Ok(tokio::spawn(async move {
            // Keep the watcher alive for as long as the task runs.
            let _watcher = watcher;
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    ev = rx.recv() => if ev.is_none() { return },
                }
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    open = burst_end(&mut rx, debounce, max_wait) => if !open { return },
                }
                this.logger
                    .debug("config file changed: reloading configuration");
                this.reload_blocking(ReloadTrigger::Watch).await;
            }
        }))
    }
}

/// Debounce: wait until no further event arrives for `debounce`, but at most `max_wait` in
/// total, so that continuous events cannot put off a reload forever. Returns `false` when the
/// channel is closed.
async fn burst_end(rx: &mut mpsc::Receiver<()>, debounce: Duration, max_wait: Duration) -> bool {
    let quiet = async {
        loop {
            tokio::select! {
                () = tokio::time::sleep(debounce) => return true,
                ev = rx.recv() => if ev.is_none() { return false },
            }
        }
    };
    tokio::time::timeout(max_wait, quiet).await.unwrap_or(true)
}

/// Errors starting the `--watch-config` watcher.
#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error("--watch-config requires --config")]
    NoConfigPath,
    #[error("cannot watch config path {0}")]
    BadPath(PathBuf),
    #[error("file watcher failed: {0}")]
    Notify(#[from] notify::Error),
}

/// Whether a watcher event concerns the config file (by file name: the parent directory is
/// watched, and platforms may report canonicalised paths). Pure access events (e.g. our own
/// reads) are ignored.
fn is_relevant(event: &notify::Event, name: &OsString) -> bool {
    if matches!(event.kind, notify::EventKind::Access(_)) {
        return false;
    }
    event
        .paths
        .iter()
        .any(|p| p.file_name().is_some_and(|n| n == name.as_os_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TEST_ENV_LOCK;
    use crate::logging::LogLevel;

    /// A `Write` sink that can be read back.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    fn temp_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rcs-reload-unit-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("config.toml")
    }

    const BASE: &str = "http_port = 18080\nsocks_port = 18081\n\
        [profiles.corp]\ntype = \"http\"\nhost = \"10.0.0.2\"\nport = 3128\n\
        [[routing.rules]]\nhost = \"a.example\"\ntarget = \"corp\"\n";

    fn reloader(name: &str, text: &str, args: &[&str]) -> (Reloader, PathBuf, Captured) {
        let path = temp_path(name);
        std::fs::write(&path, text).unwrap();
        let mut full = vec!["rusty-conduit-switch", "--config", path.to_str().unwrap()];
        full.extend_from_slice(args);
        let cli = {
            let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            CliInput::try_parse_from(full).unwrap()
        };
        let cfg = Config::from_cli(cli.clone()).unwrap();
        cfg.validate().unwrap();
        let cap = Captured::default();
        let logger = Logger::with_writer(LogLevel::Info, Box::new(cap.clone()));
        let lists = crate::load_block_lists(&cfg, &logger).unwrap();
        let input = cfg.routing_input_with(lists.as_deref());
        let shared = RoutingState::from_input(&input, DialerOptions::default())
            .unwrap()
            .shared();
        (
            Reloader::new(shared, cli, cfg, lists, DialerOptions::default(), logger),
            path,
            cap,
        )
    }

    fn route_profile(r: &Reloader, host: &str) -> String {
        let state = r.shared().load_full();
        let req = crate::router::RouteRequest {
            inbound: crate::config::Inbound::Http,
            host,
            port: 80,
            scheme: Some("http"),
            url: None,
        };
        state
            .router
            .route(&req)
            .unwrap()
            .profile_label()
            .to_string()
    }

    #[test]
    fn reload_swaps_routes_and_increments_generation() {
        let (r, path, cap) = reloader("swap", BASE, &[]);
        assert_eq!(r.generation(), 0);
        assert_eq!(route_profile(&r, "a.example"), "corp");
        std::fs::write(&path, BASE.replace("a.example", "b.example")).unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(s.generation, 1);
        assert_eq!((s.profiles, s.rules), (3, 1));
        assert!(s.ignored.is_empty());
        assert_eq!(r.generation(), 1);
        assert_eq!(route_profile(&r, "a.example"), "direct");
        assert_eq!(route_profile(&r, "b.example"), "corp");
        assert!(
            cap.text()
                .contains("config reloaded generation=1 profiles=3 rules=1"),
            "{}",
            cap.text()
        );
    }

    #[test]
    fn reload_preserves_traffic_counters() {
        let (r, path, _cap) = reloader("counters", BASE, &[]);
        let before = r.shared().load().counters.clone();
        before.track("rule-a", "corp").finish(10, 20);
        std::fs::write(&path, BASE.replace("a.example", "b.example")).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        let after = r.shared().load();
        assert_eq!(
            after.counters, before,
            "reload must share the live counters"
        );
        let corp = after
            .counters
            .profile("corp")
            .expect("counted before reload");
        assert_eq!((corp.hits, corp.bytes_in, corp.bytes_out), (1, 10, 20));
    }

    #[test]
    fn reload_drops_counters_of_removed_rules_and_profiles() {
        let text =
            format!("{BASE}[profiles.lab]\ntype = \"http\"\nhost = \"10.0.0.3\"\nport = 3128\n");
        let (r, path, _cap) = reloader("prune", &text, &[]);
        let counters = r.shared().load().counters.clone();
        counters.track("[routing] rule #1", "corp").finish(1, 2);
        counters.track("[routing] rule #1", "lab").finish(3, 4);
        std::fs::write(&path, BASE.replace("a.example", "b.example")).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        let after = r.shared().load();
        assert!(
            after.counters.profile("corp").is_some(),
            "corp still exists"
        );
        assert!(after.counters.profile("lab").is_none(), "lab was removed");
        assert!(
            after.counters.rule("[routing] rule #1").is_none(),
            "the unnamed rule at position 1 changed"
        );
    }

    #[test]
    fn invalid_reload_keeps_previous_snapshot() {
        let (r, path, cap) = reloader("invalid", BASE, &[]);
        let before = r.shared().load_full();
        std::fs::write(&path, "[[routing.rules]\nnot toml").unwrap();
        assert!(matches!(
            r.reload_once(ReloadTrigger::Manual),
            Err(ReloadError::Config(_))
        ));
        std::fs::write(&path, "[routing]\ndefault = \"missing\"\n").unwrap();
        assert!(r.reload_once(ReloadTrigger::Manual).is_err());
        assert!(Arc::ptr_eq(&before, &r.shared().load_full()));
        assert_eq!(r.generation(), 0);
        assert!(
            cap.text().contains("keeping generation=0"),
            "{}",
            cap.text()
        );
        // A later valid file still reloads.
        std::fs::write(&path, BASE).unwrap();
        assert_eq!(r.reload_once(ReloadTrigger::Manual).unwrap().generation, 1);
    }

    #[test]
    fn unreadable_config_file_keeps_previous_snapshot() {
        let (r, path, cap) = reloader("bad-file", BASE, &[]);
        let before = r.shared().load_full();
        let rejected = |problem: &str| {
            let err = r.reload_once(ReloadTrigger::Manual).unwrap_err();
            assert!(
                matches!(err, ReloadError::Config(ConfigError::ReadFile { .. })),
                "{err:?}"
            );
            assert!(err.to_string().ends_with(problem), "{err}");
            assert!(Arc::ptr_eq(&before, &r.shared().load_full()));
            assert!(
                cap.text()
                    .lines()
                    .last()
                    .is_some_and(|l| l.contains("keeping generation=0") && l.contains(problem)),
                "{}",
                cap.text()
            );
        };

        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(4 * 1024 * 1024 + 1).unwrap();
        drop(file);
        rejected("file is larger than 4096 KiB");

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        rejected("not a regular file");
        std::fs::remove_dir(&path).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/dev/zero", &path).unwrap();
            rejected("not a regular file");
            std::fs::remove_file(&path).unwrap();
        }

        // A good file reloads again.
        std::fs::write(&path, BASE).unwrap();
        assert_eq!(r.reload_once(ReloadTrigger::Manual).unwrap().generation, 1);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn bad_password_file_keeps_previous_snapshot() {
        let (r, path, cap) = reloader("bad-password-file", BASE, &[]);
        let before = r.shared().load_full();
        let secret = path.with_file_name("corp_pass");
        let text = BASE.replace(
            "port = 3128\n",
            &format!("port = 3128\npassword_file = {secret:?}\n"),
        );
        std::fs::write(&path, text).unwrap();
        let rejected = |problem: &str| {
            let err = r.reload_once(ReloadTrigger::Manual).unwrap_err();
            assert!(
                matches!(
                    err,
                    ReloadError::Config(ConfigError::ResolvePassword { .. })
                ),
                "{err:?}"
            );
            assert!(err.to_string().ends_with(problem), "{err}");
            assert!(Arc::ptr_eq(&before, &r.shared().load_full()));
            assert!(!cap.text().contains("canary-secret"), "{}", cap.text());
        };

        std::fs::write(&secret, "canary-secret".repeat(64 * 1024)).unwrap();
        rejected("file is larger than 64 KiB");
        std::fs::remove_file(&secret).unwrap();

        std::fs::create_dir(&secret).unwrap();
        rejected("not a regular file");
        std::fs::remove_dir(&secret).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/dev/zero", &secret).unwrap();
            rejected("not a regular file");
            std::fs::remove_file(&secret).unwrap();
        }

        // A good file reloads, and the running config keeps the path, not the password.
        std::fs::write(&secret, "canary-secret\n").unwrap();
        assert_eq!(r.reload_once(ReloadTrigger::Manual).unwrap().generation, 1);
        let corp = r.active.lock().unwrap().cfg.profiles["corp"].clone();
        assert_eq!((corp.password, corp.password_file), (None, Some(secret)));
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn non_reloadable_changes_are_reported_and_ignored() {
        let (r, path, cap) = reloader("nonreload", BASE, &[]);
        let text = "max_connections = 7\n".to_string()
            + &BASE.replace("http_port = 18080", "http_port = 18090")
            + "[logging]\nlevel = \"DEBUG\"\n";
        std::fs::write(&path, text).unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(
            s.ignored,
            vec!["http_port", "max_connections", "logging.level"]
        );
        assert!(
            cap.text()
                .contains("ignored until restart: http_port, max_connections, logging.level"),
            "{}",
            cap.text()
        );
        // Still pinned: the same change is reported again on the next reload.
        assert_eq!(
            r.reload_once(ReloadTrigger::Manual).unwrap().ignored.len(),
            3
        );
    }

    #[test]
    fn mitm_upstream_tls_changes_require_restart() {
        let (r, path, cap) = reloader("mitm-tls", BASE, &[]);
        std::fs::write(
            &path,
            format!("{BASE}[mitm]\ninsecure = true\ninsecure_hosts = [\"dev.local\"]\n"),
        )
        .unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(s.ignored, vec!["mitm.insecure_hosts", "mitm.insecure"]);
        assert!(
            cap.text()
                .contains("ignored until restart: mitm.insecure_hosts, mitm.insecure"),
            "{}",
            cap.text()
        );
        // Pinned: the running config keeps strict upstream verification.
        let active = r.active.lock().unwrap();
        assert!(!active.cfg.mitm_insecure);
        assert!(active.cfg.mitm_insecure_hosts.is_empty());
    }

    #[test]
    fn error_page_change_requires_restart() {
        let (r, path, cap) = reloader("error-page", BASE, &[]);
        std::fs::write(&path, format!("error_page = \"/new/page.html\"\n{BASE}")).unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(s.ignored, vec!["error_page"]);
        assert!(
            cap.text().contains("ignored until restart: error_page"),
            "{}",
            cap.text()
        );
        // Pinned: the running config keeps the error page it started with.
        assert_eq!(r.active.lock().unwrap().cfg.error_page, None);
    }

    #[test]
    fn cli_overrides_are_reapplied_on_reload() {
        let (r, path, _cap) = reloader("cli", BASE, &["--connect-timeout", "3s"]);
        assert_eq!(r.shared().load().connect_timeout, Duration::from_secs(3));
        std::fs::write(&path, format!("connect_timeout = \"7s\"\n{BASE}")).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(r.shared().load().connect_timeout, Duration::from_secs(3));
    }

    #[test]
    fn reloadable_scalars_follow_the_file() {
        let (r, path, _cap) = reloader("scalars", BASE, &[]);
        std::fs::write(
            &path,
            format!(
                "connect_timeout = \"4s\"\n[tcp_keepalive]\nidle = \"0s\"\n\
                 [filter]\nblock = [\"bad.example\"]\n{}",
                BASE.replace("http_port = 18080\nsocks_port = 18081\n", "")
            ),
        )
        .unwrap();
        // Ports come back as defaults in the file: reported, not applied.
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(s.ignored, vec!["http_port", "socks_port"]);
        let state = r.shared().load_full();
        assert_eq!(state.connect_timeout, Duration::from_secs(4));
        assert_eq!(state.keepalive, None);
        assert!(state.filter.is_some());
    }

    #[test]
    fn self_loop_is_rejected_against_active_listeners() {
        let (r, path, _cap) = reloader("selfloop", BASE, &[]);
        std::fs::write(
            &path,
            BASE.replace(
                "host = \"10.0.0.2\"\nport = 3128",
                "host = \"127.0.0.1\"\nport = 18081",
            ),
        )
        .unwrap();
        assert!(r.reload_once(ReloadTrigger::Manual).is_err());
        assert_eq!(r.generation(), 0);
    }

    #[test]
    fn watcher_relevance_filters_by_file_name() {
        use notify::event::{AccessKind, CreateKind, ModifyKind};
        let name = OsString::from("config.toml");
        let ev = |kind, p: &str| notify::Event::new(kind).add_path(PathBuf::from(p));
        assert!(is_relevant(
            &ev(notify::EventKind::Modify(ModifyKind::Any), "/x/config.toml"),
            &name
        ));
        assert!(is_relevant(
            &ev(
                notify::EventKind::Create(CreateKind::File),
                "/private/x/config.toml"
            ),
            &name
        ));
        assert!(!is_relevant(
            &ev(notify::EventKind::Modify(ModifyKind::Any), "/x/other.toml"),
            &name
        ));
        assert!(!is_relevant(
            &ev(notify::EventKind::Access(AccessKind::Any), "/x/config.toml"),
            &name
        ));
    }

    #[tokio::test]
    async fn watcher_requires_config_path() {
        let cfg = Config::default();
        let shared = RoutingState::from_input(&cfg.routing_input(), DialerOptions::default())
            .unwrap()
            .shared();
        let r = Arc::new(Reloader::new(
            shared,
            CliInput::default(),
            cfg,
            None,
            DialerOptions::default(),
            Logger::with_writer(LogLevel::Quiet, Box::new(std::io::sink())),
        ));
        assert!(matches!(
            r.spawn_watcher(Duration::from_millis(10), CancellationToken::new()),
            Err(WatchError::NoConfigPath)
        ));
        assert!(matches!(
            r.reload_once(ReloadTrigger::Manual),
            Err(ReloadError::NoConfigPath)
        ));
    }

    /// Sends an event every 5 ms, `count` times, like the watcher callback does.
    fn send_events(count: usize) -> (mpsc::Receiver<()>, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel::<()>(1);
        let task = tokio::spawn(async move {
            for _ in 0..count {
                let _ = tx.try_send(());
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Keep the channel open.
            std::future::pending::<()>().await;
        });
        (rx, task)
    }

    #[tokio::test]
    async fn a_burst_of_events_is_coalesced() {
        let (mut rx, task) = send_events(20);
        rx.recv().await.unwrap();
        let debounce = Duration::from_millis(500);
        assert!(burst_end(&mut rx, debounce, Duration::from_secs(60)).await);
        assert!(rx.try_recv().is_err(), "the whole burst is one reload");
        task.abort();
    }

    #[tokio::test]
    async fn continuous_events_end_the_burst_after_max_wait() {
        let (mut rx, task) = send_events(usize::MAX);
        rx.recv().await.unwrap();
        // Far longer than the gap between two events, so only `max_wait` can end it.
        let debounce = Duration::from_secs(60);
        let ended = burst_end(&mut rx, debounce, Duration::from_millis(200));
        let ended = tokio::time::timeout(Duration::from_secs(30), ended).await;
        assert_eq!(ended, Ok(true));
        task.abort();
    }

    #[tokio::test]
    async fn a_closed_event_channel_ends_the_watcher() {
        let (tx, mut rx) = mpsc::channel::<()>(1);
        drop(tx);
        let wait = Duration::from_secs(60);
        assert!(!burst_end(&mut rx, wait, wait).await);
    }

    #[test]
    fn mitm_bypass_hosts_change_requires_restart() {
        let (r, path, cap) = reloader("mitm-bypass", BASE, &[]);
        std::fs::write(
            &path,
            format!("{BASE}[mitm]\nbypass_hosts = [\"bank.example\"]\n"),
        )
        .unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(s.ignored, vec!["mitm.bypass_hosts"]);
        assert!(
            cap.text()
                .contains("ignored until restart: mitm.bypass_hosts"),
            "{}",
            cap.text()
        );
        // Pinned: the running config keeps an empty bypass list.
        let active = r.active.lock().unwrap();
        assert!(active.cfg.mitm_bypass_hosts.is_empty());
    }

    #[test]
    fn routing_rule_bypass_mitm_hot_reloads() {
        let (r, path, _cap) = reloader("rule-bypass-mitm", BASE, &[]);
        std::fs::write(&path, format!("{BASE}bypass_mitm = true\n")).unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(s.ignored.is_empty(), "{:?}", s.ignored);
        let active = r.active.lock().unwrap();
        assert!(active.cfg.routing.rules[0].bypass_mitm);
    }

    #[test]
    fn reload_warns_once_about_a_new_insecure_https_profile() {
        const WARNING: &str = "WARN: upstream proxy TLS certificate verification is skipped";
        let gw = "[profiles.gw]\ntype = \"https\"\nhost = \"gw.example\"\nport = 443\n";
        let strict = format!("{BASE}{gw}");
        let insecure = format!("{strict}tls_insecure_skip_verify = true\n");
        let (r, path, cap) = reloader("upstream-tls", &strict, &[]);
        let warnings = || cap.text().matches(WARNING).count();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(warnings(), 0, "{}", cap.text());

        std::fs::write(&path, &insecure).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(warnings(), 1, "{}", cap.text());
        assert!(cap.text().contains("tls_insecure_skip_verify: gw"));
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(warnings(), 1, "{}", cap.text());

        // Off is silent; on again is news again.
        std::fs::write(&path, &strict).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(warnings(), 1, "{}", cap.text());
        std::fs::write(&path, &insecure).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(warnings(), 2, "{}", cap.text());
    }

    // ---- Blocklist files ----

    /// Whether the active snapshot's filter or lists refuse `host`.
    fn denied(r: &Reloader, host: &str) -> bool {
        let req = crate::router::RouteRequest::new(crate::config::Inbound::Http, host, 443);
        r.shared().load_full().router.route(&req).is_err()
    }

    fn active_lists(r: &Reloader) -> Option<Arc<BlocklistFiles>> {
        r.active.lock().unwrap().block_lists.clone()
    }

    /// `BASE` with `head` and these list files; the files are paths next to the config.
    fn with_lists(head: &str, lists: &[&Path]) -> String {
        format!("{head}block_lists = {lists:?}\n{BASE}")
    }

    /// Write a list file into the folder of the test `name`.
    fn list_file(name: &str, file: &str, text: &str) -> PathBuf {
        let path = temp_path(name).with_file_name(file);
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn reload_keeps_unchanged_block_lists_and_rereads_their_files() {
        let list = list_file("lists-same", "ads.txt", "ads.example.com\n");
        let text = with_lists("", &[&list]);
        let (r, path, _cap) = reloader("lists-same", &text, &[]);
        let files = active_lists(&r).unwrap();
        assert!(denied(&r, "x.ads.example.com"));

        std::fs::write(&path, text.replace("a.example", "b.example")).unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(s.ignored.is_empty(), "{:?}", s.ignored);
        assert_eq!(route_profile(&r, "b.example"), "corp");
        assert!(denied(&r, "x.ads.example.com"));
        assert!(Arc::ptr_eq(&files, &active_lists(&r).unwrap()));

        // A changed list file applies with the reload, without waiting for the refresh task.
        assert!(!denied(&r, "new.example.com"));
        std::fs::write(&list, "ads.example.com\nnew.example.com\n").unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(denied(&r, "new.example.com"));
        assert!(Arc::ptr_eq(&files, &active_lists(&r).unwrap()));
    }

    #[test]
    fn reload_replaces_changed_block_lists() {
        let one = list_file("lists-changed", "one.txt", "one.example.com\n");
        let two = list_file("lists-changed", "two.txt", "two.example.com\n");
        let (r, path, _cap) = reloader("lists-changed", &with_lists("", &[&one]), &[]);
        let old = Arc::downgrade(&active_lists(&r).unwrap());
        assert!(denied(&r, "one.example.com") && !denied(&r, "two.example.com"));

        std::fs::write(&path, with_lists("", &[&two])).unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(s.ignored.is_empty(), "{:?}", s.ignored);
        assert!(!denied(&r, "one.example.com") && denied(&r, "two.example.com"));
        assert_eq!(active_lists(&r).unwrap().paths(), [two]);
        // Nothing else holds the old files, so their refresh task ends.
        assert!(old.upgrade().is_none());
    }

    #[test]
    fn emptied_block_lists_end_blocking_and_restore_the_allowlist() {
        let list = list_file("lists-emptied", "ads.txt", "example.com\n");
        let allow = "allow = [\"ok.example.com\"]\n";
        let (r, path, _cap) = reloader("lists-emptied", &with_lists(allow, &[&list]), &[]);
        assert!(denied(&r, "ads.example.com"));
        assert!(!denied(&r, "ok.example.com") && !denied(&r, "other.example"));

        // `allow` alone is an allowlist.
        std::fs::write(&path, with_lists(allow, &[])).unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(s.ignored.is_empty(), "{:?}", s.ignored);
        assert!(active_lists(&r).is_none());
        assert!(!denied(&r, "ok.example.com") && denied(&r, "other.example"));

        // Without `allow` either, nothing is refused.
        std::fs::write(&path, BASE).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(!denied(&r, "ads.example.com") && !denied(&r, "other.example"));
    }

    #[test]
    fn reload_says_once_that_an_allowlist_became_exceptions() {
        const NOTICE: &str = "--allow rules are exceptions to the blocklists";
        let list = list_file("lists-notice", "ads.txt", "ads.example.com\n");
        let allow = "allow = [\"ok.example.com\"]\n";
        let (r, path, cap) = reloader("lists-notice", &format!("{allow}{BASE}"), &[]);
        assert!(denied(&r, "other.example"));

        std::fs::write(&path, with_lists(allow, &[&list])).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(!denied(&r, "other.example"));
        assert_eq!(cap.text().matches(NOTICE).count(), 1, "{}", cap.text());

        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(cap.text().matches(NOTICE).count(), 1, "{}", cap.text());
    }

    #[test]
    fn rejected_reload_keeps_the_old_block_lists() {
        let one = list_file("lists-rejected", "one.txt", "one.example.com\n");
        let two = list_file("lists-rejected", "two.txt", "two.example.com\n");
        let (r, path, _cap) = reloader("lists-rejected", &with_lists("", &[&one]), &[]);
        let files = active_lists(&r).unwrap();
        let bad_target = with_lists("", &[&two]).replace("\"corp\"", "\"missing\"");
        let too_many = with_lists("", &vec![two.as_path(); 33]);
        for text in [bad_target, too_many] {
            std::fs::write(&path, text).unwrap();
            assert!(matches!(
                r.reload_once(ReloadTrigger::Manual),
                Err(ReloadError::Config(_))
            ));
            assert_eq!(r.generation(), 0);
            assert!(denied(&r, "one.example.com") && !denied(&r, "two.example.com"));
            assert!(Arc::ptr_eq(&files, &active_lists(&r).unwrap()));
        }
    }

    #[test]
    fn reload_to_an_unusable_block_list_keeps_the_old_lists_and_allowlist() {
        let name = "lists-unusable";
        let good = list_file(name, "good.txt", "good.example.com\n");
        let other = list_file(name, "other.txt", "other.example.com\n");
        let empty = list_file(name, "empty.txt", "# no entries\n");
        let huge = list_file(name, "huge.txt", "huge.example.com\n");
        // Only the length counts, so nothing needs to be written.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&huge)
            .and_then(|f| f.set_len(128 * 1024 * 1024 + 1))
            .unwrap();
        let missing = good.with_file_name("missing.txt");
        // A folder is unreadable as a file on every platform, even for root.
        let folder = good.parent().unwrap().to_path_buf();
        let allow = "allow = [\"ok.example.com\"]\n";

        // From an allowlist: it must not become exceptions to a list that blocks nothing.
        let (r, path, cap) = reloader(name, &format!("{allow}{BASE}"), &[]);
        let before = r.shared().load_full();
        for (bad, problem) in [
            (&missing, "missing.txt: cannot read"),
            (&folder, "not a regular file"),
            (&empty, "empty.txt has no usable entries"),
            (&huge, "huge.txt is larger than 128 MiB"),
        ] {
            // One bad file is enough, also next to a good one.
            for lists in [vec![bad.as_path()], vec![good.as_path(), bad.as_path()]] {
                std::fs::write(&path, with_lists(allow, &lists)).unwrap();
                let err = r.reload_once(ReloadTrigger::Manual).unwrap_err();
                assert!(matches!(err, ReloadError::BlockListFiles(_)), "{err:?}");
                assert!(err.to_string().contains(problem), "{err}");
                assert!(Arc::ptr_eq(&before, &r.shared().load_full()));
                assert!(active_lists(&r).is_none());
                assert!(!denied(&r, "ok.example.com") && denied(&r, "other.example"));
            }
        }
        assert_eq!(
            cap.text()
                .matches("keeping generation=0: blocklist")
                .count(),
            8,
            "{}",
            cap.text()
        );

        // From a working list: it keeps blocking.
        let (r, path, _cap) = reloader(name, &with_lists("", &[&good]), &[]);
        let files = active_lists(&r).unwrap();
        std::fs::write(&path, with_lists("", &[&good, &missing])).unwrap();
        assert!(r.reload_once(ReloadTrigger::Manual).is_err());
        assert_eq!(r.generation(), 0);
        assert!(denied(&r, "good.example.com"));
        assert!(Arc::ptr_eq(&files, &active_lists(&r).unwrap()));

        // Once every file can be used, the same paths load.
        std::fs::write(&missing, "late.example.com\n").unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(denied(&r, "good.example.com") && denied(&r, "late.example.com"));
        std::fs::write(&path, with_lists("", &[&other])).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(!denied(&r, "good.example.com") && denied(&r, "other.example.com"));
        std::fs::remove_dir_all(&folder).ok();
    }

    #[test]
    fn unchanged_block_lists_survive_a_reload_while_a_file_is_missing() {
        let list = list_file("lists-gone", "ads.txt", "ads.example.com\n");
        let text = with_lists("", &[&list]);
        let (r, path, _cap) = reloader("lists-gone", &text, &[]);
        std::fs::remove_file(&list).unwrap();
        std::fs::write(&path, text.replace("a.example", "b.example")).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert_eq!(route_profile(&r, "b.example"), "corp");
        assert!(denied(&r, "ads.example.com"));
    }

    #[test]
    fn allow_missing_block_list_reloads_without_opening_the_allowlist() {
        let name = "lists-allow-missing";
        let good = list_file(name, "good.txt", "good.example.com\n");
        let missing = good.with_file_name("missing.txt");
        let strict = "allow = [\"ok.example.com\"]\n";
        let lenient = format!("allow_missing_block_list = true\n{strict}");
        let (r, path, cap) = reloader(name, &format!("{strict}{BASE}"), &[]);
        assert!(denied(&r, "other.example"));

        std::fs::write(&path, with_lists(&lenient, &[&good, &missing])).unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(cap.text().contains("missing.txt: cannot read"));
        assert!(denied(&r, "good.example.com") && denied(&r, "other.example"));
        assert!(!denied(&r, "ok.example.com"));

        // Without the setting, the file that is still missing rejects the reload.
        let running = r.shared().load_full();
        std::fs::write(&path, with_lists(strict, &[&good, &missing])).unwrap();
        let err = r.reload_once(ReloadTrigger::Manual).unwrap_err();
        assert!(matches!(err, ReloadError::BlockListFiles(_)), "{err:?}");
        assert!(
            err.to_string().contains("missing.txt: cannot read"),
            "{err}"
        );
        assert!(Arc::ptr_eq(&running, &r.shared().load_full()));

        // Once it is there, `allow` holds exceptions.
        std::fs::write(&missing, "late.example.com\n").unwrap();
        r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(denied(&r, "late.example.com") && !denied(&r, "other.example"));
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn auth_changes_require_restart() {
        let auth = |user: &str| {
            format!("{BASE}[auth]\nusername = \"{user}\"\npassword = \"canary-secret\"\n")
        };
        let (r, path, cap) = reloader("auth", &auth("alice"), &[]);
        for text in [auth("bob"), BASE.to_string()] {
            std::fs::write(&path, text).unwrap();
            let s = r.reload_once(ReloadTrigger::Manual).unwrap();
            assert_eq!(s.ignored, ["auth"]);
            let active = r.active.lock().unwrap();
            assert_eq!(active.cfg.auth.username.as_deref(), Some("alice"));
            assert!(active.cfg.auth.password.is_some());
        }
        assert!(!cap.text().contains("canary-secret"), "{}", cap.text());

        // Half a configuration rejects the reload.
        std::fs::write(&path, format!("{BASE}[auth]\nusername = \"bob\"\n")).unwrap();
        let err = r.reload_once(ReloadTrigger::Manual).unwrap_err();
        assert!(
            matches!(err, ReloadError::Config(ConfigError::Auth(_))),
            "{err:?}"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn block_private_hot_reloads() {
        let (r, path, _cap) = reloader("block-private", BASE, &[]);
        assert!(!denied(&r, "192.168.1.1"));
        std::fs::write(&path, format!("block_private = true\n{BASE}")).unwrap();
        let s = r.reload_once(ReloadTrigger::Manual).unwrap();
        assert!(s.ignored.is_empty(), "{:?}", s.ignored);
        assert!(denied(&r, "192.168.1.1") && !denied(&r, "203.0.113.1"));
    }

    #[test]
    fn reload_warns_once_about_a_new_inline_password() {
        const WARNING: &str = "WARN: profiles.corp.password is set in clear text";
        let (r, path, cap) = reloader("inline-secret", BASE, &[]);
        let text = BASE.replace(
            "port = 3128\n",
            "port = 3128\nusername = \"u\"\npassword = \"canary-secret\"\n",
        );
        std::fs::write(&path, text).unwrap();
        for _ in 0..2 {
            r.reload_once(ReloadTrigger::Manual).unwrap();
            assert_eq!(cap.text().matches(WARNING).count(), 1, "{}", cap.text());
        }
        assert!(!cap.text().contains("canary-secret"), "{}", cap.text());
    }
}
