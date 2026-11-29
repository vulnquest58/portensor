# Community launch kit

Portensor is public, MIT-licensed, and looking for contributors and independent
testers. This kit keeps launch messaging accurate and consistent across GitHub,
social platforms, forums, and local communities.

Use the canonical links below, adapt the drafts to the audience, and follow each
community's rules. Do not post the same text everywhere without context.

The first GitHub announcement is live at
https://github.com/vulnquest58/portensor/discussions/8.

## Project facts

| Field | Value |
| :--- | :--- |
| Project | Portensor |
| Version | 1.0.0 |
| Release date | 2026-11-27 |
| License | MIT |
| Language | Rust |
| Platforms | Linux glibc, Linux static-musl, Windows x86_64, WSL2 |
| Repository | https://github.com/vulnquest58/portensor |
| Release | https://github.com/vulnquest58/portensor/releases/tag/v1.0.0 |
| Status | Risk-accepted release; P4 not closed; independent OT/ICS assessment pending |

## Canonical links

| Asset | URL |
| :--- | :--- |
| Repository | https://github.com/vulnquest58/portensor |
| v1.0.0 release | https://github.com/vulnquest58/portensor/releases/tag/v1.0.0 |
| Contributing guide | https://github.com/vulnquest58/portensor/blob/main/CONTRIBUTING.md |
| Launch discussion | https://github.com/vulnquest58/portensor/discussions/8 |
| Discussions | https://github.com/vulnquest58/portensor/discussions |
| Good first issues | https://github.com/vulnquest58/portensor/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22 |
| Benchmark evidence | https://github.com/vulnquest58/portensor/blob/main/docs/benchmark-validation.md |
| Live validation | https://github.com/vulnquest58/portensor/blob/main/docs/live-metasploitable-full-suite.md |
| Security policy | https://github.com/vulnquest58/portensor/blob/main/SECURITY.md |

## Canonical copy

### One-liner

Portensor is an accuracy-first TCP/UDP port scanner in Rust that pairs raw SYN
discovery with semantic handshake verification to cut false positives.

### Short description

Portensor is an open-source TCP/UDP port scanner written in Rust. It combines
high-speed raw SYN discovery with semantic handshake verification, banner
grabbing, passive OS fingerprinting, defense awareness, and differential
auditing. It is built for authorized security testing and network inventory
work where a long list of "open" ports is not good enough.

### Longer description

Most fast scanners optimize for packets per second. Portensor optimizes for
defensible results. It discovers candidates quickly, then verifies handshakes,
captures bounded banners, validates application protocols, and scores each
finding with inspectable evidence. It also classifies middleboxes, TCP tarpits,
SYN proxies, and rate limiting so operators can see when the network is lying to
them.

Portensor is written in Rust, runs on Linux, WSL2, and Windows, and ships as
glibc, static-musl, and Windows binaries. It includes TLS inspection, UDP
probes, active and passive OS fingerprinting, scope enforcement, CISA KEV and
EPSS prioritization, JSON/JSONL/SARIF/Markdown/HTML output, resumable scans,
distributed sharding, and a cross-language probe and script engine.

## What to emphasize

- **Accuracy over raw speed.** The differentiator is evidence-backed results,
  not another SYN blaster.
- **Defense awareness.** Tarpits, SYN proxies, rate limiting, and middleboxes
  are classified rather than silently counted as open ports.
- **Operational fit.** Scope enforcement, resumable scans, diffing, structured
  output, and a diagnostic `doctor` command.
- **Extensibility.** Declarative TOML probes, sidecar and sandboxed WASM
  scripts, pack fixtures, and a digest-verified marketplace.
- **Open development.** MIT license, public roadmap, contributor guide, and
  good first issues.

## What not to claim

Portensor v1.0.0 is a **risk-accepted release**. P4 is not closed, and the
project has not been independently assessed for OT/ICS environments.

Do not describe Portensor as:

- production-ready, certified, or independently audited;
- undetectable or universally evasion-proof;
- free of false positives in every environment;
- a replacement for an authorized penetration test or human review;
- approved for OT/ICS use without a separate assessment.

Also:

- Link the benchmark evidence when citing performance or accuracy.
- Say that benchmarks are controlled-lab or documented live-validation results,
  not universal guarantees.
- Note that Windows Npcap raw-SYN is unverified or covered by the recorded
  waiver, and that full-range PingPong parity is not established.
- State that GitHub Releases is the only authorized publication channel.
- Include the authorized-use warning.
- Disclose your affiliation with the project.
- Do not manipulate votes, spam communities, or send unsolicited bulk messages.

## Ready-to-post drafts

### GitHub announcement or Discussion

**Title:** Portensor v1.0.0 is live: help us make accurate scanning the default

**Body:**

> Portensor is an open-source TCP/UDP port scanner written in Rust, and v1.0.0
> is now available.
>
> Most fast scanners optimize for packets per second. Portensor starts with fast
> raw SYN discovery, then verifies handshakes, captures bounded banners, checks
> application protocols, and scores each finding with inspectable evidence. It
> also classifies tarpits, SYN proxies, rate limiting, and middleboxes instead
> of treating every SYN-ACK as a real service.
>
> The project is looking for contributors and independent testers:
>
> - Rust developers: scanner accuracy, IPv6, TLS, output formats, performance.
> - Network and security researchers: false-positive analysis, probes, and
>   authorized lab validation.
> - Technical writers: quick starts, troubleshooting, and reproducible
>   workflows.
> - Windows, macOS, and OT/ICS testers: independent validation and gap reports.
>
> Start with the contributing guide, browse the good first issues, or open a
> discussion with a workflow you want to make reproducible.
>
> Portensor is MIT-licensed. Scan only systems you own or have written
> authorization to test. v1.0.0 is a risk-accepted release; P4 is not closed,
> and the project is not independently assessed for OT/ICS environments.
>
> Repository: https://github.com/vulnquest58/portensor
> Release: https://github.com/vulnquest58/portensor/releases/tag/v1.0.0
> Contributing: https://github.com/vulnquest58/portensor/blob/main/CONTRIBUTING.md

### Show HN

**Title:** Show HN: Portensor - accuracy-first port scanner with semantic verification

**Body:**

> I built Portensor because fast scans kept producing results I could not
> defend. A SYN-ACK is not proof of an open service when the network is full of
> tarpits, SYN proxies, and middlebox drop rules.
>
> Portensor does fast raw SYN discovery, then verifies handshakes, grabs bounded
> banners, checks application protocols, fingerprints the TCP/IP stack, and
> scores every finding with evidence. It also classifies the defenses it
> encounters, supports TLS and UDP probes, and can diff scans over time.
>
> It is written in Rust, runs on Linux, WSL2, and Windows, and is MIT-licensed.
> v1.0.0 is a risk-accepted release: P4 is not closed, Windows Npcap raw-SYN is
> unverified or covered by a waiver, and the project is not independently
> assessed for OT/ICS environments.
>
> I am looking for Rust developers, network engineers, security researchers,
> writers, and independent testers. The contributing guide and good first
> issues are linked from the repository.
>
> Repository: https://github.com/vulnquest58/portensor
> Benchmarks: https://github.com/vulnquest58/portensor/blob/main/docs/benchmark-validation.md
>
> Authorized testing only.

### Reddit r/netsec

**Title:** Portensor v1.0.0 - an accuracy-first TCP/UDP scanner with semantic verification

**Body:**

> Author here. Portensor is an open-source TCP/UDP port scanner written in Rust.
> It is built around a simple premise: a fast scan is not useful if the results
> cannot be defended.
>
> Portensor performs raw SYN discovery, then verifies handshakes, captures
> bounded banners, validates application protocols, fingerprints the TCP/IP
> stack, and scores findings with inspectable evidence. It classifies TCP
> tarpits, SYN proxies, rate limiting, and middleboxes, and supports differential
> auditing between scans.
>
> The v1.0.0 release includes Linux glibc, Linux static-musl, and Windows
> binaries. It is a risk-accepted release: P4 is not closed, and the project has
> not been independently assessed for OT/ICS environments.
>
> I am looking for contributors and independent testers, especially people who
> can validate Windows Npcap behavior, packet-loss accuracy, and OT/ICS probe
> coverage. The contributing guide and good first issues are in the repository.
>
> Repository: https://github.com/vulnquest58/portensor
> Benchmark evidence: https://github.com/vulnquest58/portensor/blob/main/docs/benchmark-validation.md
>
> Authorized testing only. Do not scan systems you do not own or have written
> permission to test.

### Reddit r/rust

**Title:** Portensor v1.0.0: a Rust port scanner with raw SYN, WASM plugins, and evidence-based accuracy

**Body:**

> Author here. Portensor is an MIT-licensed TCP/UDP scanner written in Rust. The
> interesting engineering problem is not sending SYNs quickly; it is deciding
> which responses are real.
>
> The scanner combines raw IPv4/IPv6 SYN discovery, async connect verification,
> bounded banner capture, protocol-native probes, TLS inspection, and passive
> TCP/IP fingerprinting. It also has a cross-language plugin engine with
> sandboxed WASM modules and sidecar processes, a TOML probe engine, and
> structured output formats.
>
> I would especially welcome help with IPv6 edge cases, Windows Npcap behavior,
> performance under packet loss, and test coverage for output formats. The
> contributing guide covers the development setup and good first issues.
>
> Repository: https://github.com/vulnquest58/portensor
> Architecture: https://github.com/vulnquest58/portensor/blob/main/docs/architecture.md
>
> v1.0.0 is a risk-accepted release; see the repository for the current
> limitations. Authorized testing only.

### Reddit r/cybersecurity

**Title:** Portensor v1.0.0: a scanner that classifies tarpits, SYN proxies, and middleboxes instead of counting them as open ports

**Body:**

> Author here. Portensor is an open-source port scanner focused on evidence-based
> results. Fast scanners often report every SYN-ACK as an open service, which
> produces noisy inventories when the network includes tarpits, SYN proxies, or
> middlebox drop rules.
>
> Portensor discovers candidates quickly, then verifies handshakes, captures
> banners, validates protocols, fingerprints the stack, and scores each finding
> with evidence. It also supports scope enforcement, differential audits, CISA
> KEV and EPSS prioritization, and structured output for pipelines.
>
> v1.0.0 is a risk-accepted release. P4 is not closed, and it has not been
> independently assessed for OT/ICS environments. I am looking for security
> researchers and network engineers to test it in authorized labs and report
> reproducible gaps.
>
> Repository: https://github.com/vulnquest58/portensor
> Contributing: https://github.com/vulnquest58/portensor/blob/main/CONTRIBUTING.md
>
> Authorized testing only.

### X / Twitter thread

1. Portensor v1.0.0 is out: an accuracy-first TCP/UDP port scanner in Rust.
   Fast discovery is table stakes. Defensible results are the point.
2. It verifies handshakes, captures bounded banners, checks protocols,
   fingerprints the stack, and scores every finding with inspectable evidence.
3. It classifies tarpits, SYN proxies, rate limiting, and middleboxes instead of
   treating every SYN-ACK as an open service.
4. Linux, WSL2, and Windows binaries. TLS, UDP, OS fingerprinting, diffing,
   scope enforcement, JSON/JSONL/SARIF, and a WASM/sidecar plugin engine.
5. The project is looking for Rust developers, network engineers, security
   researchers, writers, and independent testers. Good first issues are open.
6. Repo: https://github.com/vulnquest58/portensor
   v1.0.0 is risk-accepted; P4 is not closed. Authorized testing only.
   #rustlang #infosec #networking

### LinkedIn

> Portensor v1.0.0 is now available: an open-source TCP/UDP port scanner
> written in Rust.
>
> Most fast scanners optimize for packets per second. Portensor optimizes for
> results you can defend: raw SYN discovery, semantic handshake verification,
> bounded banner capture, protocol validation, passive OS fingerprinting, and an
> evidence score for every finding. It also classifies tarpits, SYN proxies,
> rate limiting, and middleboxes.
>
> The project is MIT-licensed and looking for contributors and independent
> testers in Rust, networking, security research, technical writing, and
> OT/ICS. v1.0.0 is a risk-accepted release; P4 is not closed, and the project
> has not been independently assessed for OT/ICS environments.
>
> Repository: https://github.com/vulnquest58/portensor
> Contributing: https://github.com/vulnquest58/portensor/blob/main/CONTRIBUTING.md
>
> Scan only systems you own or have written authorization to test.

### Mastodon

> Portensor v1.0.0 is out: an accuracy-first TCP/UDP port scanner in Rust.
> Raw SYN discovery plus semantic verification, banner and protocol checks,
> passive OS fingerprinting, and defense classification. MIT licensed.
> Contributors and independent testers welcome.
> https://github.com/vulnquest58/portensor
> v1.0.0 is risk-accepted; P4 is not closed. Authorized testing only.
> #rust #infosec #networking

### Dev.to or Hashnode outline

**Title:** Why fast port scans lie, and how to verify the results

1. The problem: SYN-ACK does not always mean an open service.
2. Tarpits, SYN proxies, rate limiting, and middlebox behavior.
3. A two-phase model: discover fast, then verify semantically.
4. Scoring findings with handshake, banner, stack, and latency evidence.
5. A reproducible authorized-lab example.
6. Limitations: risk-accepted release, platform gaps, and authorized use.
7. How to contribute: probes, fixtures, docs, and independent validation.

### Discord or Matrix message

> Portensor is an open-source TCP/UDP scanner focused on accuracy over raw
> speed: raw SYN discovery, semantic verification, banner/protocol checks, OS
> fingerprinting, and defense classification. v1.0.0 is out, and the project is
> looking for Rust developers, network engineers, and independent testers.
> Repo: https://github.com/vulnquest58/portensor
> Authorized testing only. Ask a moderator before posting in community channels.

## Channel notes

| Channel | Best angle | Notes |
| :--- | :--- | :--- |
| GitHub Discussions | Canonical announcement, questions, workflows | Keep release status and authorized-use warning visible. |
| Hacker News | Technical Show HN | Lead with the problem and the architecture, not marketing claims. |
| r/netsec | Tool release with evidence | Read self-promotion rules; include limitations and authorized use. |
| r/rust | Implementation and Rust ecosystem | Focus on architecture, WASM, async, raw sockets, and testing. |
| r/cybersecurity | Accuracy and operational risk | Avoid exploit framing; emphasize authorized lab use. |
| Lobsters | Technical writeup | A reproducible benchmark or architecture post works better than a link drop. |
| X / Mastodon | Short launch thread | Link the repository and release; do not overstate readiness. |
| LinkedIn | Professional project update | Mention the contributor call-to-action and limitations. |
| Dev.to / Hashnode | Tutorial or benchmark | Include commands, evidence, and a clear limitations section. |
| Discords / Matrix | Community share | Ask permission, follow channel rules, and avoid repeated posting. |
| Meetups / conferences | Live demo | Use localhost or an isolated lab; never scan a venue network. |

## Where to submit

These links are starting points, not an instruction to post everywhere. Read the
rules, disclose your affiliation, and skip communities where self-promotion is
not allowed.

| Platform | Submission link | Suggested angle |
| :--- | :--- | :--- |
| Hacker News | https://news.ycombinator.com/submit | Show HN, technical problem first |
| Reddit r/netsec | https://www.reddit.com/r/netsec/submit | Tool release with evidence and limitations |
| Reddit r/rust | https://www.reddit.com/r/rust/submit | Architecture, raw sockets, WASM, testing |
| Reddit r/cybersecurity | https://www.reddit.com/r/cybersecurity/submit | Accuracy, false positives, authorized lab use |
| Lobsters | https://lobste.rs/stories/new | Technical writeup or benchmark |
| Dev.to | https://dev.to/new | Tutorial or benchmark with commands |
| Hashnode | https://hashnode.com/ | Tutorial or architecture post |

## Launch checklist

- [ ] Confirm the release assets, checksums, and verification instructions.
- [ ] Enable GitHub Discussions and pin the contributor welcome issue.
- [ ] Publish the GitHub announcement.
- [ ] Share with two or three relevant communities first; expand based on response.
- [ ] Include the authorized-use warning and current release limitations.
- [ ] Respond to questions and triage reports within 24-48 hours.
- [ ] Convert recurring questions into documentation or issues.
- [ ] Thank contributors publicly and credit them in release notes.
- [ ] Follow up with a technical writeup, demo, or benchmark update.
- [ ] Track stars, forks, issues, discussions, downloads, and contributor count.

## Measuring progress

Useful signals:

- stars, forks, and watchers;
- issue and discussion quality, not just volume;
- unique contributors and first-time contributors;
- independent validation reports;
- documentation fixes and new probe packs;
- release download counts and package-channel interest;
- questions that reveal missing documentation or unclear behavior.

GitHub traffic and referrer data are available to maintainers in repository
insights. Avoid optimizing for vanity metrics at the expense of accurate claims
or community trust.
