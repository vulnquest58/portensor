# Contributing to Portensor

Portensor is an open-source, accuracy-first TCP/UDP port scanner. Contributions
are welcome from Rust developers, network engineers, security researchers,
technical writers, probe and script authors, package maintainers, and
independent testers.

This guide covers the fastest path from interest to a merged contribution. By
participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Where help is most useful

You do not need to write Rust to make a meaningful contribution.

| Area | Examples | Start here |
| :--- | :--- | :--- |
| Rust and networking | Scanner accuracy, raw sockets, IPv6, TLS, output formats, performance | [Good first issues](https://github.com/vulnquest58/portensor/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) |
| Security research | False-positive analysis, middlebox behavior, new service probes, authorized lab validation | [Probe engine](docs/probe-engine.md) |
| Probe and script packs | New service checks, fixtures, OT/ICS coverage, safer defaults | [Script SDK](docs/script-sdk.md) |
| Documentation | Quick starts, troubleshooting, tutorials, output examples, demos | [Good first issues](https://github.com/vulnquest58/portensor/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) |
| Independent testing | Windows Npcap, macOS gaps, packet loss, clean-host installs, OT/ICS labs | [Development roadmap](docs/development-roadmap.md) |
| Packaging | Homebrew, Scoop, Chocolatey, AUR, containers, reproducible builds | [Packaging notes](packaging/README.md) |
| Community | Answering questions, writing about Portensor, sharing reproducible workflows | [Discussions](https://github.com/vulnquest58/portensor/discussions) |

If you are unsure where to begin, open a
[discussion](https://github.com/vulnquest58/portensor/discussions) or comment on
the [contributor welcome issue](https://github.com/vulnquest58/portensor/issues/1).

## Before you start

- **Check for an existing issue or discussion.** Duplicate reports are closed
  with a link to the canonical thread.
- **Open an issue before a large change.** Scanner semantics, CLI compatibility,
  output schemas, probe formats, and script capabilities need agreement before
  implementation.
- **Keep changes focused.** Separate refactors, behavior changes, and formatting
  into different pull requests.
- **Use only authorized targets.** Do not include customer data, private keys,
  credentials, or third-party scan results in issues, pull requests, fixtures,
  or demos.
- **Report vulnerabilities privately.** Follow [SECURITY.md](SECURITY.md). Do not
  open a public issue or pull request for a suspected vulnerability.

## Development setup

Prerequisites:

- Rust 1.99.1. The pinned toolchain in `rust-toolchain.toml` is installed
  automatically by `rustup`.
- Python 3.10+ for the benchmark and lab harness.
- Linux root or `CAP_NET_RAW` for raw SYN, ACK, and active OS fingerprinting.
- Windows raw modes require Npcap and an elevated terminal. Connect and UDP
  modes work without Npcap.

```bash
git clone https://github.com/vulnquest58/portensor.git
cd portensor
cargo build
cargo test --all-targets --all-features
python3 -m unittest discover -s bench/tests -t . -v
```

The full local gate is:

```bash
make ci
```

`make ci` runs formatting, clippy with warnings denied, the Rust test suite,
the Python benchmark tests, and a release build. Before a release, maintainers
also run:

```bash
make release-check
```

Raw-network and lab changes should be exercised with the isolated lab when
possible:

```bash
sudo make lab
sudo make lab-check
sudo make lab-down
```

The lab uses network namespaces and is intentionally destructive only inside
its own namespace. See [Lab](README.md#lab) for details.

## Pull requests

A good pull request:

1. Links the issue or discussion it resolves.
2. Explains the behavior change and the evidence that it works.
3. Adds or updates tests for the changed behavior.
4. Updates user-facing documentation and `CHANGELOG.md` under `Unreleased`.
5. Keeps unrelated formatting and dependency changes out of the diff.
6. Passes `make ci` and the relevant lab or benchmark gate.
7. Contains no secrets, credentials, private keys, or third-party target data.

Use a concise imperative subject. Prefixes such as `feat:`, `fix:`, `docs:`,
`test:`, and `release:` are welcome but not required.

Maintainers may ask for a smaller diff, additional evidence, or a compatibility
note. Compatibility expectations are documented in
[docs/compatibility-policy.md](docs/compatibility-policy.md).

## Adding probes, scripts, and fixtures

Probe packs and scripts extend the scanner without changing its core. Before
contributing one:

- Read [docs/probe-engine.md](docs/probe-engine.md) or
  [docs/script-sdk.md](docs/script-sdk.md).
- Keep new probes passive by default. Intrusive behavior must be opt-in and
  clearly marked.
- Add at least one positive fixture and one negative fixture.
- Use synthetic or sanitized responses. Do not commit live target data.
- Run the fixture suite and `make ci`.
- Document required ports, protocol assumptions, confidence, and any known
  false-positive conditions.

## Reporting bugs and requesting features

Use the repository issue templates. Include the exact version, platform, install
method, the smallest reproducible command, expected behavior, actual behavior,
and sanitized logs. For scan-accuracy reports, include the defense type if known
(direct host, rate limiting, tarpit, SYN proxy, DPI) and whether the target was
authorized.

## Security reports

Do not open a public issue for a suspected vulnerability. Use GitHub's private
vulnerability reporting:

https://github.com/vulnquest58/portensor/security/advisories/new

See [SECURITY.md](SECURITY.md) for scope, response targets, and what to include.

## Help spread the word

If Portensor is useful to you:

- Star the repository.
- Share the release with your team, community, or a relevant mailing list.
- Write a reproducible workflow, benchmark, or integration post.
- Present it at a meetup or conference with a link back to the repository.
- Cite the project and the evidence you used in writeups.
- Send corrections when a claim or benchmark no longer matches reality.

The [community launch kit](docs/launch-kit.md) contains short descriptions,
channel-specific drafts, and claim guardrails. Please follow each community's
rules and disclose your affiliation when you post.

## Recognition

Contributors are credited in release notes and pull request history. There is no
CLA. Contributions are accepted under the repository's MIT license.

## Questions

Use [GitHub Discussions](https://github.com/vulnquest58/portensor/discussions)
for usage questions, design ideas, workflows, and show-and-tell posts. Use
issues for reproducible bugs and scoped feature requests.
