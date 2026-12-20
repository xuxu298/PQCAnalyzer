# VN-PQC Readiness Analyzer

[![CI](https://github.com/xuxu298/PQCAnalyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/xuxu298/PQCAnalyzer/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/xuxu298/PQCAnalyzer?style=social)](https://github.com/xuxu298/PQCAnalyzer)
[![Lint](https://github.com/xuxu298/PQCAnalyzer/actions/workflows/lint.yml/badge.svg)](https://github.com/xuxu298/PQCAnalyzer/actions/workflows/lint.yml)

## Lint status

Lint is red, and we are not hiding it. This repo enables ruff with a rule set it has never fully satisfied — the badge has been failing on every run, not since a regression. All six runs of the workflow (#1–#6) have failed.

Current count, produced by the exact command below, on Lint run #6, commit 6181ad8, 2026-09-06 (ruff 0.16.6, as pinned in CI), unchanged since run #3:

```
$ ruff check src/ tests/
Found 170 errors.
[*] 37 fixable with the `--fix` option (28 hidden fixes can be enabled with the `--unsafe-fixes` option).
```

For the per-rule breakdown, run `ruff check --statistics src/ tests/` and read it off your own machine rather than off this page.

We publish this number instead of turning the gate off, for the same reason we publish the techniques a default SIEM does not alert on: a number you can reproduce is worth more than a green badge you cannot.

What `CI` covers, so the green means something: `pip install -e ".[dev,flow]"` then `pytest` on Python 3.10, 3.11 and 3.12. It excludes tests marked `integration` and the whole `tests/test_reporter` directory.

> **NIST has finalized post-quantum standards and plans to deprecate RSA and elliptic-curve cryptography after 2030. No known quantum computer can break them today. This tool finds where you still use them and drafts a migration roadmap with cost estimates.**

Scan your infrastructure for quantum-vulnerable cryptography. Get a migration roadmap with cost estimates. Maps findings to NIST FIPS 203/204.

[Tieng Viet](#tieng-viet) | [English](#features)

![Demo](docs/demo.gif)

### Scan output at a glance

![Scan output](docs/scan_screenshot.png)

As measured on 2026-12-20 (two runs each), Cloudflare and Google serve hybrid `X25519MLKEM768` (IANA 0x11EC) by default — the scanner detects this via an active TLS 1.3 ClientHello probe and marks those endpoints SAFE. github.com still negotiated classical `ECDHE` in both runs, so it gets flagged `CRITICAL` (harvest-now-decrypt-later exposure) with the NIST FIPS 203 replacement (`ML-KEM-768`) called out. The scan surfaces what's actually on the wire, not what a server *could* support.

### Flow Analysis (HNDL Radar) in action

![Flow demo](docs/flow_demo.gif)

`scan pcap` groups packets into 5-tuple flows, parses the TLS/SSH handshake, classifies each flow's data sensitivity from SNI/port rules, and scores `HNDL = 100 × V × S × R × E`. The demo above runs on a **synthetic fixture** (`docs/fixtures/flow_demo.pcap`) shipped in the repo — every handshake byte is hand-crafted in `scripts/mk_flow_demo_pcap.py` so results are deterministic and offline-reproducible. For real traffic, feed any PCAP you captured yourself (see [capture recipes](docs/flow-analysis.md#feeding-real-traffic)).

---

## Features

### Community Edition (this repo)

- **Crypto Inventory Scanner** — TLS endpoints, certificates, SSH/VPN configs, source code
- **Flow Analysis (HNDL Radar)** — Parse PCAP traffic (tcpdump capture, Wireshark export, SPAN-port dump), score each flow's Harvest-Now-Decrypt-Later exposure with V × S × R × E. No decryption keys needed — handshakes travel in plaintext. See [`docs/flow-analysis.md`](docs/flow-analysis.md) for capture recipes.
- **PQC Benchmarker** — Compare classical vs PQC algorithms (ML-KEM, ML-DSA) on your hardware
- **Migration Roadmap** — Risk scoring, priority engine, 4-phase migration plan with cost estimation
- **Compliance Checker** — NIST FIPS 203/204, SP 800-131A, SP 800-57
- **CLI** — Full command-line interface with rich output
- **Bilingual** — Vietnamese/English support
- **JSON output** — Scan results and roadmaps exported as structured JSON

### VPQ Audit (commercial edition)

This repository is the free edition: maintained for bug fixes, under the MIT
License. New features land in **[VPQ Audit](https://vpqaudit.atkvn.com)**, the
licensed edition built on the same scanner core, which adds:

- **Certificate & key estate** — certificates from file systems, TLS endpoints and LDAP/AD, de-duplicated, with the CA hierarchy and the blast radius of each CA key
- **Reports** — CycloneDX 1.7 CBOM (certificates as `certificate` assets), PDF/HTML executive reports, SARIF for CI
- **Remediation** — configuration bundles and playbooks to move services to hybrid post-quantum key exchange, and before/after reports that show what was closed
- **Operations** — web UI, multi-tenant, OIDC SSO, role-based access, hash-chained audit log, scheduled scans with webhook alerts
- **Deployment** — on-premises Docker or an offline (air-gapped) bundle; assessment data stays in your environment

Found a bug or have a question? Open an issue: https://github.com/xuxu298/PQCAnalyzer/issues

VPQ Audit: **https://vpqaudit.atkvn.com** · support@atkvn.com

## Why This Tool?

- **The dates are set** — NIST IR 8547 (final, October 2026) deprecates RSA and elliptic-curve algorithms in NIST standards after 2030 and disallows them after 2035. Traffic recorded today could be decrypted later if a large enough quantum computer is built.
- **One CLI** — scan, benchmark, roadmap, cost estimate and compliance check.
- **One command to know where you stand** — `pqc-analyzer scan tls yourdomain.com`
- **Offline-first** — works in air-gapped environments and CI/CD pipelines.

## Quick Start

### Install

```bash
pip install -e .
```

With development tools:

```bash
pip install -e ".[dev]"
```

With PQC benchmark support (requires liboqs):

```bash
pip install -e ".[benchmark]"
```

With PCAP flow analysis support:

```bash
pip install -e ".[flow]"
```

### CLI Usage

```bash
# Scan a TLS endpoint
pqc-analyzer scan tls example.com --port 443

# Scan SSH configuration
pqc-analyzer scan ssh /etc/ssh/sshd_config

# Scan VPN configuration
pqc-analyzer scan vpn /etc/openvpn/server.conf

# Scan source code for crypto usage
pqc-analyzer scan code /path/to/project/src

# Scan config files (nginx, apache, haproxy)
pqc-analyzer scan config /etc/nginx/nginx.conf

# Analyse a PCAP capture (HNDL Radar)
# See docs/flow-analysis.md for capturing real traffic (tcpdump, SPAN, Wireshark)
pqc-analyzer scan pcap corp_edge.pcap -o flow_report.json

# Generate migration roadmap (accepts scanner OR flow JSON)
pqc-analyzer roadmap scan_results.json

# Run PQC benchmark
pqc-analyzer benchmark kem --iterations 1000
pqc-analyzer benchmark sign --iterations 1000

# Export results as JSON
pqc-analyzer scan tls example.com -o results.json
```

### Docker

```bash
docker build -t pqc-analyzer .
docker run pqc-analyzer scan tls example.com
```

## After you clone: three minutes, one number

The scan produces a number about **your** infrastructure, not ours. One command gets it:

```bash
pip install -e .
pqc-analyzer scan tls yourdomain.com --port 443 -o results.json
```

`results.json` holds every endpoint the scanner reached, the key exchange each one actually
negotiated, and a risk level per finding. Two follow-ups read the same file:

```bash
pqc-analyzer roadmap results.json      # priority order, effort estimate, phase plan
```

Before you act on a score, read what it is made of: [docs/hndl-scoring.md](docs/hndl-scoring.md)
explains V x S x R x E, and [docs/flow-analysis.md](docs/flow-analysis.md) covers capturing your
own traffic instead of the fixture shipped here.

**Then tell me what it said.** Open an issue using the **Scan result** template. Paste the roadmap
summary — or the whole JSON with hostnames removed, it stays useful without them — plus one line
about what you pointed it at. I answer in the thread, in writing: which finding I would fix first,
and why that one. No call, no signup, no email address needed.

If it got something wrong about your infrastructure, that is the single most useful thing you can
send me. A scanner that is confidently wrong on your estate is worse than no scanner, and I cannot
find that failure mode from here.

### What this tool does not do

- **No third-party audit.** Every number in this repository is self-measured. The commands above
  exist so you can reproduce them, or contradict them.
- **The flow-analysis demo is not real traffic.** It runs on `docs/fixtures/flow_demo.pcap`, a
  synthetic capture generated by `scripts/mk_flow_demo_pcap.py`, deterministic on purpose.
- **It reports what is on the wire at scan time** — not what a server could support if configured
  differently, and not that a host is safe from anything beyond the specific quantum-vulnerable
  primitives listed under Scan Targets.

## Architecture

```
src/
  scanner/          # Crypto inventory scanner (TLS, cert, SSH, VPN, code)
  flow_analyzer/    # PCAP flow analyser + HNDL scorer (V x S x R x E)
  benchmarker/      # PQC performance benchmarker (KEM, signatures)
  roadmap/          # Migration roadmap (risk, recommendation, priority, cost)
  utils/            # Shared utilities (crypto DB, i18n, constants)
  cli.py            # CLI entry point (typer)

data/               # Algorithm database, NIST/Vietnam guidelines, sensitivity rules
examples/           # Demo scripts
tests/              # Test suite (scanner, roadmap, flow_analyzer, benchmarker)
```

## Scan Targets

| Scanner | Target | What it finds |
|---------|--------|---------------|
| TLS | `host:port` | Cipher suites, key exchange, protocol versions |
| Certificate | X.509 chain | Signature algorithms, key types, expiry |
| SSH | `sshd_config` | KEX, ciphers, MACs, host key algorithms |
| VPN | OpenVPN/WireGuard/IPSec configs | Crypto primitives, DH groups |
| Code | Source directories | Crypto API usage in Python/Java/Go/JS/C |
| Config | nginx/apache/haproxy | SSL/TLS settings |
| PCAP | `.pcap` / `.pcapng` | Per-flow HNDL score (TLS 1.2/1.3, SSH-2) |

## Output Format

### CLI Roadmap Output

```
Overall Risk: CRITICAL
Total findings: 5 | Critical: 2 | QV: 4

Phase 1 — Quick Wins (3-6 months)
  Enable hybrid KEX on TLS endpoints (8h)
  Upgrade SSH weak ciphers (4h)
  Total effort: 12 person-hours

Phase 2 — Core Migration (6-18 months)
  Migrate VPN to PQC-aware stack (40h)
  Update application crypto libraries (80h)
  Total effort: 120 person-hours

Cost Estimation:
  Total effort: 200 person-hours
  Timeline: 24 months
  Cost range: 80 trieu VND — 160 trieu VND

Compliance:
  NON_COMPLIANT NIST FIPS 203
  PARTIAL SP 800-131A Rev2
```

### JSON Export

All scan results and roadmaps export as structured JSON via CLI (`-o output.json`).

## Risk Levels

| Level | Description | Action |
|-------|-------------|--------|
| CRITICAL | Classical key exchange — exposed to harvest-now-decrypt-later today — or broken even classically (RSA-1024, RC4, MD5…) | Migrate first |
| HIGH | Quantum-vulnerable authentication you own: certificate keys and signatures (forging needs a quantum computer at connection time) | Plan by 2030–2035 (NIST IR 8547, October 2026: deprecated after 2030, disallowed after 2035) |
| MEDIUM | Weak but not broken | Upgrade when convenient |
| LOW | Acceptable (e.g. AES-128), or a public CA's certificate that the CA migrates | Monitor |
| SAFE | Post-quantum safe (ML-KEM, ML-DSA, hybrid key exchange) or AES-256 | No action needed |

## Testing

```bash
pytest -v                          # Run all tests
pytest --cov=src --cov-report=html # With coverage
pytest -m "not integration"        # Skip network tests
```

**257 tests** collected under the exact selection CI runs — `pytest -m "not integration" --ignore=tests/test_reporter` — counted on 2026-09-02.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

MIT License. See [LICENSE](LICENSE).

---

## Tiếng Việt

# VN-PQC Readiness Analyzer

**Công cụ đánh giá mức độ sẵn sàng chuyển đổi mật mã hậu lượng tử.**

Công cụ mã nguồn mở giúp quét thuật toán mật mã trong hạ tầng, benchmark hiệu năng PQC, và tạo lộ trình chuyển đổi — thiết kế cho bối cảnh Việt Nam/ASEAN.

### Phiên bản

| | Community (mã nguồn mở) | VPQ Audit (bản thương mại) |
|---|---|---|
| Scanner (TLS, SSH, VPN, Code) | Có | Có |
| Flow Analysis (PCAP → HNDL score) | Có | Có |
| Benchmarker (KEM, Signatures) | Có | Có |
| Roadmap + Chi phí + Tuân thủ | Có | Có |
| CLI | Có | Có |
| JSON output | Có | Có |
| **Kho chứng thư (tệp, TLS, LDAP/AD) + cây CA** | - | **Có** |
| **CBOM CycloneDX 1.7, báo cáo PDF/HTML, SARIF** | - | **Có** |
| **Gói cấu hình khắc phục + báo cáo trước/sau** | - | **Có** |
| **Web UI, đa đơn vị, SSO, phân quyền, nhật ký kiểm toán** | - | **Có** |
| **Quét theo lịch + cảnh báo webhook** | - | **Có** |
| **Cài tại chỗ / bản offline (air-gap)** | - | **Có** |

### Cài đặt nhanh

```bash
pip install -e .

# Quét TLS
pqc-analyzer scan tls example.vn --port 443

# Phân tích PCAP (HNDL Radar) — cài thêm extra "flow"
pip install -e ".[flow]"
pqc-analyzer scan pcap capture.pcap -o flow_report.json

# Tạo lộ trình chuyển đổi (nhận cả JSON scanner lẫn flow)
pqc-analyzer roadmap ket_qua.json

# Chạy benchmark
pqc-analyzer benchmark kem --iterations 1000
```

### Đối tượng sử dụng

| Người dùng | Nhu cầu | Output |
|------------|---------|--------|
| Kỹ sư IT/viễn thông | Biết hệ thống dùng crypto gì, thay bằng gì | Danh sách findings + benchmark |
| Kỹ sư bảo mật | Đánh giá risk, compliance | Risk matrix + kế hoạch xử lý |
| Nhà làm chính sách quản lý | Tổng quan hạ tầng, ngân sách, timeline | JSON (Enterprise: báo cáo điều hành + Web UI) |
| Nghiên cứu sinh | Reproduce kết quả | Raw data + JSON |

Gặp lỗi hoặc có câu hỏi? Mở một issue: https://github.com/xuxu298/PQCAnalyzer/issues

Bản này được duy trì để sửa lỗi; tính năng mới nằm ở **[VPQ Audit](https://vpqaudit.atkvn.com)**. Liên hệ **support@atkvn.com**.

---

## About

PQCAnalyzer is built and maintained by [Nguyen Dong](https://www.linkedin.com/in/dongnx/), founder of **Vradar.io** — an AI-assisted SOC platform with built-in post-quantum log transport (ML-KEM-768 + ML-DSA-65, FIPS 203/204) for enterprise customers in Vietnam and APAC.

For VPQ Audit, the licensed edition (certificate estate, CBOM/PDF reports, remediation, web UI, on-prem and air-gapped deployment): **https://vpqaudit.atkvn.com** · support@atkvn.com.

---

**Developed by:** [Nguyen Dong](https://www.linkedin.com/in/dongnx/) — Founder of vradar.io | **License:** MIT
