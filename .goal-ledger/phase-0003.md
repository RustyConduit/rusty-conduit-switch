# phase-0003 — User guides, Docker guide and DOX

- Status: done
- Owner: executor
- Depends on: phase-0004
- Goal: A reader can find, set up and understand blocklists in this tool's own docs.
- Done when: every command in Verify exits 0
- Pattern to follow: docs/USER-GUIDE-ADVANCED.md, the `--block <RULE>` table row: copy its column layout

## Context
- phase-0001, phase-0002 and phase-0004 are done: `--block-list <PATH>`, `RUSTY_CONDUIT_SWITCH_BLOCK_LIST` and TOML `block_lists` work. Read `git diff` of the earlier phases of this goal before writing, and describe only what the code does.
- Text to use for facts: accepted formats are plain domain lists, hosts files and AdGuard DNS filter lists. A name in a plain domain list or an AdGuard rule also blocks its subdomains; a hosts file blocks only the exact names it lists. Blocked requests get `403` (HTTP) or a SOCKS rejection, before any DNS lookup. Files are checked for changes every 60 seconds; a missing or broken file is logged, never stops the proxy, and keeps the last good entries. At most 32 files. The tool never downloads a list itself.
- Coverage limits to state: only clients that use the proxy are covered; a client that resolves names itself and sends an IP address is not (with SOCKS, use `socks5h://`); whole hosts are blocked, so ads served from a site's own domain are not.
- Warning to state wherever `--allow` is explained: `--allow` without `--block` is an allowlist, but together with a blocklist file its rules are only exceptions and every other destination is allowed. Only host-name rules work as exceptions to a list; IP and CIDR rules do not.
- Download command: `mkdir -p lists && curl -fsSL -o lists/pro.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt`
- Run command: `rusty-conduit-switch --config config.toml --block-list lists/pro.txt`
- Series guide URL: `https://github.com/RustyConduit/rusty-conduit-series/blob/main/docs/BLOCKLISTS.md` (the planner writes it in the series repository; it does not exist yet and must not be created here).
- Memory figures: 10 HaGeZi lists plus Steven Black and AdGuard hold 2,055,437 different names in 24.7 MB, at about 0.1 microseconds per lookup. The planner measured them with the engine's `examples/blocklist_bench.rs`.
- Order: the global filter, then the blocklists, then the routing rules. A changed list file applies within 60 seconds or at once on `SIGHUP`; a changed `block_lists` setting applies on any reload. Open connections stay open. A reload that turns an allowlist into exceptions logs the same NOTICE as startup. `test-route` shows a listed host as `status=denied_by_filter` with the list's name.
- For one or a few domains a `block` rule is still the simplest way; say so in one sentence.
- Public text: no home-lab names, private addresses other than documentation examples, or personal details.

## Scope
- In: `README.md`, `docs/USER-GUIDE-BASIC.md`, `docs/USER-GUIDE-ADVANCED.md`, `docs/DOCKER-GUIDE.md`, `docs/PERFORMANCE-AND-SIZING.md`, `DOX.md`, `tests/DOX.md`
- Out: `src/`, `tests/`, `Cargo.toml` (including the version), `docs/TODO.md`, `docs/MITM-CA-GUIDE.md`, any other repository

## Sub-tasks
1. [done] In `docs/USER-GUIDE-ADVANCED.md` add a table row after `--block`: `--block-list <PATH>`, `RUSTY_CONDUIT_SWITCH_BLOCK_LIST`, `block_lists`, *(none)*, Yes in the reload column, and a one-sentence description; add `block_lists` to the sample TOML there; and extend the paragraph `**Destination filter (`--allow` / `--block`).**` with a `**Blocklist files (`--block-list`).**` paragraph after it, and add the blocklists as their own step after `**Global filter.**` in the numbered decision order — done when: `grep -n 'block_lists' docs/USER-GUIDE-ADVANCED.md` shows the row, the sample and the section
2. [done] In `docs/USER-GUIDE-BASIC.md` add `### Block ads, trackers and malware with blocklists` right after the section that explains `--block` and `--allow` (it contains `--block "*.ads.example,10.99.0.0/16"`), with the download command and the run command given in Context, one sentence on exceptions with `--allow`, the coverage limits, and the link to the series guide — done when: the section exists and its two commands are copied exactly from Context
3. [done] In `docs/DOCKER-GUIDE.md` add a short section `Blocklists` at the end of the configuration-file section (as a `###` heading, so no section number changes) that mounts a **directory** read-only at `/etc/rusty-conduit-switch/lists`, says why a single-file mount misses updates (the update replaces the file by a rename), and links to the series guide for a scheduled update — done when: the heading exists and the numbered headings are unchanged
4. [done] In `docs/PERFORMANCE-AND-SIZING.md` add one paragraph on blocklist memory with the figures in Context, saying that they were measured in the engine's benchmark — done when: the paragraph names 2,055,437 names and 24.7 MB
5. [done] In `README.md` add a `**Blocklists:**` bullet directly after the bullet about the allowlist and blocklist, or as the second bullet of the feature list if there is none, linking to the new section of the basic guide — done when: `grep -n 'Blocklists' README.md` shows it
6. [done] In `DOX.md` add a Feature Map entry `**Subscribed blocklists**` after the allow/block entry (or last if there is none), with its Start and Files, and a project rule: this tool reads list files and never downloads them, and `--allow` next to a list holds exceptions only; and in `tests/DOX.md` name the blocklist coverage in the entries of `routing_rules.rs` and `hot_reload.rs` — done when: both are in `DOX.md` and `grep -ci blocklist tests/DOX.md` prints at least 2

## Verify
```sh
grep -q 'block_lists' docs/USER-GUIDE-ADVANCED.md
grep -q 'RUSTY_CONDUIT_SWITCH_BLOCK_LIST' docs/USER-GUIDE-ADVANCED.md
grep -q 'pro-onlydomains.txt' docs/USER-GUIDE-BASIC.md
grep -q 'BLOCKLISTS.md' docs/DOCKER-GUIDE.md
grep -q '24.7 MB' docs/PERFORMANCE-AND-SIZING.md
grep -q 'Blocklists' README.md
grep -q 'Subscribed blocklists' DOX.md
grep -qi blocklist tests/DOX.md
test -z "$(git status --porcelain -- src 'tests/*.rs' Cargo.toml Cargo.lock)"
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- the code does something other than what Context says → stop, set Status: needs-human — reason: the difference
- a guide has no place that matches a sub-task → stop, set Status: needs-human — reason: the file and the heading list
- a check in Verify still fails after two attempts → stop, set Status: needs-human — reason: the command and its output

## Log
- (append-only, one line per event)
- planner: added `tests/DOX.md` to the scope, as the phase-0001 report pointed out
- sub-task 1: advanced guide: table row, sample TOML, `Blocklist files` section and decision step; also `validate`, `test-route`, hot-reload and error-page passages, which would otherwise be out of date
- sub-task 2: basic guide section with the two commands from Context, and the `--allow` warning
- sub-task 3: Docker guide `### Blocklists` in section 4
- sub-task 4: blocklist memory paragraph in the sizing guide
- sub-task 5: README bullet, second in the list, because no allow/block bullet exists
- sub-task 6: DOX.md rule and Feature Map entry (last, no allow/block entry exists); two entries in tests/DOX.md
- phase verified; sub-task marks were written together at the end, not one by one

## Evidence
- (append-only: command → observed result)
- 1 to 6: every `grep` in Verify → exit 0; `grep -ci blocklist tests/DOX.md` → 2; numbered headings of the Docker guide unchanged
- Verify: `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; `cargo test --locked` → exit 0, 155 passed, 0 failed; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- the two commands of the basic guide, run as written with the debug binary → 240864 names blocked, 0 lines skipped; a listed host and its subdomain 403; an `--allow` exception and an unlisted host passed the filter (502, no such name)
- sample TOML of the advanced guide with `block_lists` uncommented: `validate --settings-only` → config OK; all relative links and anchors in README.md and docs/ resolve
