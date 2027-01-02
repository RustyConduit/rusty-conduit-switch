//! `import-airswitch` subcommand: [`run_import`] reads an AirSwitch / ZeroOmega /
//! SwitchyOmega `.bak` backup, converts it with the engine's importer
//! ([`rusty_conduit_engine::import`], re-exported here), and writes the commented TOML to
//! stdout by default, or to `-o <path>`, refusing to overwrite unless `--force`.

pub use rusty_conduit_engine::import::*;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Exit code for a failed import.
const EXIT_FAILED: u8 = 1;

/// Largest `.bak` backup accepted, in bytes (16 MiB).
const MAX_BAK_FILE_SIZE: u64 = 16 * 1024 * 1024;

/// Reads a backup of at most [`MAX_BAK_FILE_SIZE`] bytes. Only regular files are accepted:
/// the type is checked before opening, because opening a FIFO blocks, and again on the open
/// handle in case the path was swapped in between.
fn read_bak(path: &Path) -> io::Result<Vec<u8>> {
    let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
    if !fs::metadata(path)?.is_file() {
        return Err(not_regular());
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BAK_FILE_SIZE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BAK_FILE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file is larger than {} MiB",
                MAX_BAK_FILE_SIZE / (1024 * 1024)
            ),
        ));
    }
    Ok(bytes)
}

/// Creates `path`, failing if anything (a symlink included) is already there. The TOML can
/// hold upstream passwords, so on Unix only the owner may read it.
fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates a private temporary file next to `path`, so that it can be renamed onto it.
fn create_temp_sibling(path: &Path) -> io::Result<(PathBuf, File)> {
    const MAX_ATTEMPTS: u32 = 100;
    let mut attempt = 0;
    loop {
        let name = format!(".rcs-import-{}-{attempt}.tmp", std::process::id());
        let tmp = path.with_file_name(name);
        match create_private(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            // Left behind by a crashed run, or taken by a parallel one: try the next name.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < MAX_ATTEMPTS => {
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Atomically puts a new private file holding `bytes` at `path`. An existing file is
/// replaced, never written to, so a symlink at `path` is replaced too and its target is left
/// alone. On an error `path` is unchanged and the temporary file is removed.
fn replace_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (tmp, file) = create_temp_sibling(path)?;
    let replaced = write_synced(file, bytes).and_then(|()| fs::rename(&tmp, path));
    if replaced.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    replaced
}

/// Writes `bytes`, syncs them to disk, and closes `file` (Windows cannot rename it while open).
fn write_synced(mut file: File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()
}

/// `import-airswitch <BAK_PATH> [-o OUT] [--profile NAME] [--force]`. TOML goes to `out`
/// (or `output`); warnings and errors go to `err`. Returns the process exit code.
pub fn run_import(
    bak_path: &Path,
    output: Option<&Path>,
    profile: Option<&str>,
    force: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let fail = |err: &mut dyn Write, msg: String| {
        let _ = writeln!(err, "import-airswitch: {msg}");
        EXIT_FAILED
    };
    let text = match read_bak(bak_path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => return fail(err, format!("cannot read {}: {e}", bak_path.display())),
    };
    let opts = {
        let mut import_options = ImportOptions::default();
        import_options.profile = profile.map(str::to_string);
        import_options
    };
    let imp = match convert(&text, &opts) {
        Ok(i) => i,
        Err(e) => return fail(err, e.to_string()),
    };
    let source_name = bak_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| bak_path.display().to_string());
    let toml = render_toml(&imp, &source_name);

    for w in &imp.warnings {
        let _ = writeln!(err, "warning: {w}");
    }
    match output {
        None => {
            if let Err(e) = out.write_all(toml.as_bytes()).and_then(|_| out.flush()) {
                return fail(err, format!("cannot write output: {e}"));
            }
        }
        Some(path) => {
            let written = if force {
                replace_private(path, toml.as_bytes())
            } else {
                create_private(path)
                    .and_then(|mut f| f.write_all(toml.as_bytes()).and_then(|_| f.flush()))
            };
            match written {
                Ok(()) => {
                    let _ = writeln!(err, "import-airswitch: wrote {} ({imp})", path.display());
                }
                Err(e) if !force && e.kind() == io::ErrorKind::AlreadyExists => {
                    return fail(
                        err,
                        format!(
                            "refusing to overwrite existing file {} (pass --force to replace it)",
                            path.display()
                        ),
                    )
                }
                Err(e) => return fail(err, format!("cannot write {}: {e}", path.display())),
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, FileConfig};

    const BAK: &str = r#"{
      "-startupProfileName": "auto switch",
      "schemaVersion": 2,
      "+Work Proxy": {"name": "Work Proxy", "profileType": "FixedProfile",
        "fallbackProxy": {"scheme": "http", "host": "10.0.0.2", "port": 3128},
        "auth": {"fallbackProxy": {"username": "alice", "password": "pa\"ss"}},
        "bypassList": [{"conditionType": "BypassCondition", "pattern": "<local>"},
                       {"conditionType": "BypassCondition", "pattern": "[::1]"}]},
      "+auto switch": {"name": "auto switch", "profileType": "SwitchProfile",
        "defaultProfileName": "direct",
        "rules": [
          {"condition": {"conditionType": "HostWildcardCondition", "pattern": "*.corp.example"},
           "profileName": "Work Proxy", "note": "corp \"hosts\""},
          {"condition": {"conditionType": "HostLevelsCondition", "minValue": 0, "maxValue": 0},
           "profileName": "Work Proxy"},
          {"condition": {"conditionType": "HostRegexCondition", "pattern": "(?<=a)b"},
           "profileName": "Work Proxy"}
        ]}
    }"#;

    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("rcs-import-unit-{}-{name}", std::process::id()))
    }

    #[test]
    fn rendered_toml_parses_and_validates() {
        let imp = convert(BAK, &ImportOptions::default()).unwrap();
        let text = render_toml(&imp, "Options.bak");
        assert!(text.contains("# Imported from AirSwitch profile \"Work Proxy\""));
        assert!(text.contains("# SKIPPED:"), "{text}");
        let file = FileConfig::from_toml_str(&text, Path::new("x.toml")).unwrap();
        let cfg = Config {
            profiles: file.profiles,
            routing: file.routing,
            ..Config::default()
        };
        cfg.validate().unwrap();
        crate::router::Router::from_input(&cfg.routing_input()).unwrap();
        assert_eq!(cfg.routing.rules.len(), 2);
        assert_eq!(
            cfg.profiles["work_proxy"]
                .password
                .as_ref()
                .map(|p| p.expose()),
            Some("pa\"ss")
        );
        assert_eq!(cfg.routing.rules[0].name.as_deref(), Some("corp \"hosts\""));
    }

    #[test]
    fn run_import_refuses_overwrite_without_force() {
        let bak = tmp("in.bak");
        let out_path = tmp("out.toml");
        std::fs::write(&bak, BAK).unwrap();
        std::fs::write(&out_path, "keep").unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_import(&bak, Some(&out_path), None, false, &mut out, &mut err),
            EXIT_FAILED
        );
        assert!(String::from_utf8_lossy(&err).contains("--force"));
        assert_eq!(std::fs::read_to_string(&out_path).unwrap(), "keep");

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_import(&bak, Some(&out_path), None, true, &mut out, &mut err),
            0
        );
        assert!(std::fs::read_to_string(&out_path)
            .unwrap()
            .contains("[profiles.work_proxy]"));
        let err = String::from_utf8_lossy(&err);
        assert!(err.contains("warning:") && err.contains("wrote"), "{err}");
        assert!(!err.contains("pa\"ss"));
        std::fs::remove_file(bak).ok();
        std::fs::remove_file(out_path).ok();
    }

    #[test]
    fn run_import_reports_errors() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_import(
                Path::new("/nonexistent/x.bak"),
                None,
                None,
                false,
                &mut out,
                &mut err
            ),
            EXIT_FAILED
        );
        assert!(String::from_utf8_lossy(&err).contains("cannot read"));
    }

    #[test]
    fn failed_force_leaves_no_temp_file() {
        let bak = tmp("dir-in.bak");
        let dir = tmp("force-dir");
        // A non-empty directory at the output path makes the final rename fail.
        let target = dir.join("out.toml");
        fs::create_dir_all(target.join("sub")).unwrap();
        fs::write(&bak, BAK).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_import(&bak, Some(&target), None, true, &mut out, &mut err);
        let left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        fs::remove_file(&bak).ok();
        fs::remove_dir_all(&dir).ok();
        let err = String::from_utf8_lossy(&err);
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("cannot write"), "{err}");
        assert_eq!(left, ["out.toml"]);
    }

    #[test]
    fn force_skips_a_taken_temp_name() {
        let dir = tmp("taken-dir");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.toml");
        let (first, file) = create_temp_sibling(&path).unwrap();
        drop(file);
        fs::write(&first, "other").unwrap();
        replace_private(&path, b"new").unwrap();
        let (kept, written) = (fs::read(&first).unwrap(), fs::read(&path).unwrap());
        fs::remove_dir_all(&dir).ok();
        assert_eq!(kept, b"other");
        assert_eq!(written, b"new");
    }

    /// Runs an import to stdout that must fail without output, and returns its stderr.
    fn rejected(bak: &Path) -> String {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_import(bak, None, None, false, &mut out, &mut err),
            EXIT_FAILED
        );
        assert!(out.is_empty());
        String::from_utf8(err).unwrap()
    }

    #[test]
    fn run_import_rejects_oversized_backup() {
        let bak = tmp("big.bak");
        let file = File::create(&bak).unwrap();
        file.set_len(MAX_BAK_FILE_SIZE).unwrap();
        assert_eq!(read_bak(&bak).unwrap().len() as u64, MAX_BAK_FILE_SIZE);
        file.set_len(MAX_BAK_FILE_SIZE + 1).unwrap();
        drop(file);
        let err = rejected(&bak);
        fs::remove_file(&bak).ok();
        assert!(err.contains("larger than 16 MiB"), "{err}");
    }

    #[test]
    fn run_import_rejects_directory_backup() {
        let err = rejected(&std::env::temp_dir());
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn run_import_rejects_device_backup() {
        let err = rejected(Path::new("/dev/zero"));
        assert!(err.contains("not a regular file"), "{err}");
    }
}
