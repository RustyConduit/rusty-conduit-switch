# rusty-conduit-switch

**A single-binary Auto Switch proxy daemon in Rust: route every HTTP/HTTPS and SOCKS4/4a/5 connection by ordered rules to upstream proxies or failover chains—with live blocklists, zero-drop hot reload, and AirSwitch `.bak` import.**

[![Release](https://img.shields.io/github/v/release/RustyConduit/rusty-conduit-switch)](https://github.com/RustyConduit/rusty-conduit-switch/releases)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/website-rustyconduit.lazyway.io-2563eb)](https://rustyconduit.lazyway.io/)

[Releases](https://github.com/RustyConduit/rusty-conduit-switch/releases) · [Basic Guide](docs/USER-GUIDE-BASIC.md) · [Advanced Reference](docs/USER-GUIDE-ADVANCED.md) · [Docker Guide](docs/DOCKER-GUIDE.md) · [Sizing](docs/PERFORMANCE-AND-SIZING.md) · [Desktop App](https://github.com/RustyConduit/rusty-conduit-gui)

> [!IMPORTANT]
> **For development, testing, labs, and homelabs.** These tools are well tested and built
> with care, but nothing here is promised to be production-ready, and **inbound authentication is
> off by default**. Keep them on loopback or a private network you control.

---

<p align="center">
  <img src="https://raw.githubusercontent.com/RustyConduit/rusty-conduit-series/main/site/img/flow-switch.svg" alt="Apps connect to rusty-conduit-switch, which watches config.toml and routes office hosts, homelab subnets, blocked ad domains, and default traffic by first matching rule">
</p>

## Highlights

- **Ordered Auto Switch routing:** Match connections top-to-bottom by host, wildcard, regex, IP/CIDR, port, host levels, weekday, time of day, or full URL—sending each to `direct`, `block`, or named `http`, `https`, `socks5`, and `socks4a` upstreams.
- **Failover chains:** Point any rule at an ordered list (`["bastion", "corp", "direct"]`). Fallback triggers only on TCP connect or proxy handshake failure, never mid-stream.
- **Zero-drop atomic hot reload:** Reload profiles, rules, and filters on `SIGHUP` or `--watch-config` without dropping active tunnels. Invalid edits are logged and rejected safely.
- **AirSwitch / ZeroOmega import:** Convert browser-extension `.bak` backups straight into ready-to-validate TOML with `import-airswitch`, and dry-run any host with `test-route`.
- **Live blocklists & no local DNS leaks:** Load domain, hosts, or AdGuard DNS blocklists (`--block-list`) with 60-second live refresh, and pass hostnames unresolved to upstreams by default.
- **Access control:** Require one username and password from HTTP and SOCKS5 clients (`--auth-user`, `--auth-password-file`), and block private and loopback destinations with `--block-private`.
- **Opt-in pure-Rust HTTPS MITM & low footprint:** ~8 MB RAM idle and ~27 KB per open tunnel on Linux (see [sizing](docs/PERFORMANCE-AND-SIZING.md)), with `rustls` + `ring` (zero OpenSSL), per-rule `bypass_mitm`, structured access logs, and custom error pages.

## Try it in 60 seconds

Download a prebuilt binary from **[Releases](https://github.com/RustyConduit/rusty-conduit-switch/releases)**, build with `cargo install --path .`, or run with Docker:

```toml
# config.toml
[profiles.corp]
type = "http"
host = "10.0.0.2"
port = 3128

[profiles.bastion]
type = "socks5"
host = "127.0.0.1"
port = 1081

[routing]
default = "direct"

[[routing.rules]]
name = "internal-with-failover"
host_wildcard = ["*.internal.example"]
target = ["bastion", "corp"]
```

To check that a download (from v2.8.0 on) was built by this project's release workflow, which is shared from the engine repository:

```sh
gh attestation verify <file> --repo RustyConduit/rusty-conduit-switch \
  --signer-repo RustyConduit/rusty-conduit-engine
```

Or generate `config.toml` from an AirSwitch / ZeroOmega backup, dry-run a route, and start with hot reload:

```sh
rusty-conduit-switch import-airswitch OmegaOptions.bak -o config.toml
rusty-conduit-switch validate --config config.toml
rusty-conduit-switch test-route --config config.toml api.internal.example:443
rusty-conduit-switch --config config.toml --watch-config
```

With Docker (multi-arch `amd64` / `arm64`):

```sh
docker run --rm -p 127.0.0.1:3128:3128 -p 127.0.0.1:1080:1080 \
  -v "$PWD/conf:/etc/rusty-conduit-switch:ro" \
  ghcr.io/rustyconduit/rusty-conduit-switch:2 \
  --config /etc/rusty-conduit-switch/config.toml --watch-config
```

## Part of the RustyConduit family

- Want a visual **Auto Switch Routing Pipeline**, drag-ordered rules with live hit bars, and an interactive Route Tester? Build rules in the **[RustyConduit Desktop App](https://github.com/RustyConduit/rusty-conduit-gui)** and export straight to `config.toml`.
- Need an SSH bastion as an upstream? Pair `rusty-conduit-switch` with **[rusty-conduit-ssh](https://github.com/RustyConduit/rusty-conduit-ssh)**.
- Looking for browser-side per-site switching? Pair with **[AirSwitch](https://airswitch.lazyway.io/)**.
- Looking for complete Docker Compose labs and HAProxy scale-out? Start at **[rusty-conduit-series](https://github.com/RustyConduit/rusty-conduit-series)**.

## Documentation

| Guide | What's inside |
| :--- | :--- |
| **[Basic User Guide](docs/USER-GUIDE-BASIC.md)** | Installing, connecting browsers & CLIs, your first routing config, AirSwitch import, blocklists, and hot reload |
| **[Advanced User Guide](docs/USER-GUIDE-ADVANCED.md)** | Complete CLI / env / TOML reference, upstream & composite profiles, all routing conditions, failover, hot reload, MITM, logging, and error pages |
| **[MITM CA Guide](docs/MITM-CA-GUIDE.md)** | Generating a PEM or PKCS#12 CA with `openssl` and trusting it on Linux, macOS, Windows, and Firefox |
| **[Performance, Footprint & Sizing](docs/PERFORMANCE-AND-SIZING.md)** | Measured CPU/RAM footprint, `ulimit -n` and `somaxconn` tuning, concurrent sizing, and caps |
| **[Docker Guide](docs/DOCKER-GUIDE.md)** | Images, `docker run` & Compose recipes, config hot reload, reaching upstream containers, secrets, and health checks |
| **[TODO](docs/TODO.md)** | Planned features and open items |

## License

BSD-3-Clause — see [LICENSE](LICENSE).
