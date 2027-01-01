# phase-0001 — Harden import-airswitch file permissions, atomic --force, and bounded .bak reads (F-03, F-28)

- Status: done
- Owner: executor
- Depends on: none
- Goal: Create `import-airswitch -o` output files with Unix `0o600` permissions, make `--force` write via an atomic `0o600` same-directory temp file + rename (never following symlinks), and bound `.bak` input reads to regular files ≤16 MiB.
- Done when: `cargo test --locked -- import::` and `cargo test --locked --test airswitch_import` pass with new regression tests for `0o600` permissions, symlink safety under `--force`, and oversized/non-regular `.bak` rejection.
- Pattern to follow: `src/import.rs:25-75` (`run_import`)

## Context
- `import-airswitch` exports upstream proxy credentials as inline plaintext `password = "..."` in the generated TOML (`src/import.rs:55-65`).
- Currently `OpenOptions::new().write(true)` sets no Unix mode, creating files with default umask (`0o644`, world-readable).
- With `--force`, `create(true).truncate(true).open(path)` follows symlinks (overwriting symlink targets) and keeps permissive modes on pre-existing files.
- `std::fs::read(bak_path)` (`src/import.rs:28`) has no regular-file check or size limit.

## Scope
- In: `src/import.rs`, `tests/airswitch_import.rs`
- Out: `src/config.rs`, `src/reload.rs`, `src/lib.rs`, `Cargo.toml`, `DOX.md`, `docs/`

## Sub-tasks
1. [done] Replace `std::fs::read(bak_path)` in `src/import.rs:28` with a bounded regular-file reader (`MAX_BAK_FILE_SIZE = 16 * 1024 * 1024`, checking `fs::metadata(bak_path)?.is_file()` before opening, `file.metadata()?.is_file()` after opening, and reading via `file.take(MAX_BAK_FILE_SIZE + 1)`) — done when: tests confirm oversized `.bak` files (>16 MiB), directories, and (on Unix) `/dev/zero` are rejected cleanly.
2. [done] On Unix (`#[cfg(unix)]`), set `OpenOptionsExt::mode(0o600)` when creating new `-o <OUT>` files without `--force` (`create_new(true)`) — done when: a Unix test verifies the newly created `-o` file has mode `0o600`.
3. [done] When `--force` is set in `src/import.rs:55-65`, create a unique sibling temp file in `path`'s parent directory using `create_new(true)` (with `mode(0o600)` on Unix), write + flush + sync/close it, and atomically `fs::rename(&tmp, path)` (removing `&tmp` on write/rename error) so `--force` never follows symlinks and always produces a `0o600` file on Unix — done when: a Unix test verifies `--force` replaces a symlink itself without modifying the symlink's target file and sets mode `0o600` on the resulting file (and non-`--force` still returns an AlreadyExists error).
4. [done] Run phase verification — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked -- import::
cargo test --locked --test airswitch_import
```

## Escalate when
- `fs::rename` over an existing file on Windows requires special handling or breaks an existing `tests/airswitch_import.rs` expectation → stop, set Status: needs-human — reason: describe the exact Windows vs Unix behavior needed.

## Log
- (append-only, one line per event)
- sub-task 1: added read_bak (regular-file check before and after open, 16 MiB cap via take) in src/import.rs, with tests for oversized, directory and /dev/zero input
- sub-task 2: added create_private (create_new + mode 0o600 on Unix) in src/import.rs and used it for -o without --force
- sub-task 3: --force now writes a create_new 0o600 sibling temp file, syncs, closes and renames it over the output (temp removed on error); added symlink, mode, temp-cleanup and taken-temp-name tests
- sub-task 4: ran every command in ## Verify, plus the full test suite and a Windows-target type check; phase done

## Evidence
- (append-only: command → observed result)
- `cargo test --locked -- import::` → 6 passed, 0 failed (incl. run_import_rejects_oversized_backup, _directory_backup, _device_backup)
- `cargo test --locked --test airswitch_import` → 13 passed, 0 failed (incl. binary_output_file_is_private: mode 0o600)
- `cargo test --locked --test airswitch_import` → 15 passed, 0 failed (incl. binary_force_replaces_a_symlink_and_keeps_its_target, binary_force_makes_an_existing_file_private, binary_output_flag_refuses_overwrite_without_force); `cargo test --locked -- import::` → 8 passed, 0 failed
- `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; `cargo test --locked -- import::` → 8 passed, 0 failed; `cargo test --locked --test airswitch_import` → 15 passed, 0 failed; extra: `cargo test --locked` → all suites passed, 0 failed; `cargo check --locked --tests --target x86_64-pc-windows-gnu` → exit 0 (compiled only, not run on Windows; one dead-code warning in tests/hot_reload.rs, outside this phase)
