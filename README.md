# Your Personal AI Team OS
### Multi-Agent Group Chat, Second Brain & Passkey-Gated Mobile Remote

> **Stop babysitting single-threaded chat tabs.** Run an autonomous multi-agent engineering crew in your terminal (`f1_tui`), capture device notifications into a clean Markdown second brain (`phone_bridge`), and approve high-risk actions from anywhere through a biometric WebAuthn passkey boundary (`m_gate`).

---

## Why This Starter Kit Exists — 3 Core Pillars

### 1. Autonomous AI Group Chat + Biometric Passkey Control
Multiple specialized agents (`DevBot`, `OpsBot`, `ReviewerBot`) collaborate inside one unified terminal command center. Whenever an action crosses a destructive or external boundary, terminal approval is **strictly blocked**: the agent emits a SHA-256 hash-locked decision card linking to the Passkey Gate (`/gate/decide`), where only a human WebAuthn session (`passkey-net`)—never the local agent channel (`local-bot`)—can confirm execution.

### 2. Zero-Friction Second Brain & Privacy-First Phone Bridge
Instead of brittle headless browsers or scraping restricted social platforms, an allowlisted Android `NotificationListenerService` forwards only incoming push summaries already delivered to your handset—dropping ongoing events, group summaries, and OTP/2FA/login codes on-device—through an HMAC-authenticated AWS Lambda relay into deduplicated monthly Markdown logs.

### 3. Unified F1 Terminal + Mobile Remote with Pluggable Adapters
Combine agent chat, legal public RSS digests, filtered phone alerts, and third-party work tools (`ConnectorPlugin`) in a single low-friction feed. Domain-specific integrations live in `plugins/` outside core, keeping secrets, internal portals, and business logic cleanly decoupled.

---

## Screenshot Gallery (Privacy-Free Demo Data)

### F1 Command Center & Unified AI Feed
![F1 Command Center](assets/screenshots/01-f1-command-center.png)
*Unified feed merging AI agent chat (`DevBot`, `OpsBot`), hash-locked `[DECISION REQUIRED]` cards pointing to `127.0.0.1:8787/gate/decide`, legal public RSS digests, and OTP-filtered phone bridge notifications.*

### Passkey-Gated Mobile Remote (`/gate`)
![Mobile Passkey Gate](assets/screenshots/02-mobile-passkey-gate.png)
*WebAuthn biometric review card paired with the Dual-Channel Trust Boundary: `passkey-net` confirms SHA-256 hash-locked actions while `local-bot` receives HTTP `403 Forbidden` regardless of spoofed headers.*

### End-to-End Architecture & Phone Bridge Flow
![Architecture and Phone Bridge](assets/screenshots/03-architecture-phone-bridge.png)
*Decoupled flow from device notification allowlisting and Lambda PII redaction to read-only Markdown ingestion, SSRF-hardened F1 feeds, and human-only passkey confirmation.*

---

## Hardened Security & Threat Model

| Attack Vector | Control Implemented | Module |
|---|---|---|
| **SSRF & Redirect Bypass** | `ipaddress` check blocking private, loopback, link-local, RFC 6598 CGNAT, multicast, IPv4-mapped IPv6, URL credentials, and unsafe HTTP `30x` redirect targets | `f1_tui/relax_feed.py` |
| **Path Traversal & Symlink Write** | `..` / null-byte rejection, `realpath` containment check, symlink target refusal before atomic writes | `f1_tui/app.py`, `m_gate/store.py` |
| **Untrusted Plugin Code Execution** | Strict `allowed_prefixes=("plugins.",)` and `issubclass(..., ConnectorPlugin)` enforcement | `f1_tui/adapter.py` |
| **Privilege Escalation / Header Spoofing** | Channel trust bound to listener instance (`local-bot` always denied HTTP `403`), ignoring spoofed `X-Channel`/`X-Forwarded-For` | `m_gate/server.py`, `m_gate/auth.py` |
| **Timing & TOCTOU Tampering** | Constant-time `hmac.compare_digest` on bridge keys & SHA-256 decision/exec digests | `m_gate/store.py`, `phone_bridge/lambda_bridge/handler.py` |
| **XSS & Framing** | `html.escape(..., quote=True)` plus `CSP`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer` | `m_gate/server.py` |
| **State & Metadata Leaks** | Atomic `0o600` state files inside `0o700` dirs; pre-publish scanner rejects secrets, real IPs, and PNG `tEXt`/`iTXt`/`eXIf` metadata | `scripts/security_scan.py` |

---

## Quickstart

### 1. Configure Environment & Plugins

```bash
cp .env.example .env
cp config.example.json config.json
# Edit .env and config.json with your own ports (e.g. 127.0.0.1:8787), bucket names, and feeds.
```

### 2. Run Smoke, Security Scan & Full Test Suite

```bash
python3 -m unittest discover -s tests -v
python3 -m f1_tui.app --smoke
python3 scripts/security_scan.py .
```

### 3. Add a Custom Connector Plugin

Subclass `ConnectorPlugin` from `f1_tui/adapter.py` (see `plugins/example_plugin.py`) and register `plugins.your_plugin:YourPlugin` in `config.json`.

---

## 한국어 요약 (Korean Overview)

**Personal AI Team OS**는 여러 AI 에이전트 협업, 스마트폰 알림 기반 세컨드 브레인, 패스키 지문 승인 원격 제어를 하나로 묶은 범용 스타터 템플릿입니다.

1. **AI 단톡방 자율 협업 + 패스키 지문 통제 (`m_gate`)**: 에이전트가 자유롭게 작업하고 `[DECISION REQUIRED]` 카드를 올리되, 위험 승인·발송 실행은 `127.0.0.1:8787/gate`의 WebAuthn 패스키 세션(`passkey-net`)에서만 확정됩니다. 로컬 봇 채널(`/var/run/starter/gate.sock`, `local-bot`)은 승인 요청 시 항상 HTTP `403`으로 차단됩니다.
2. **무마찰 세컨드 브레인 · 폰 브리지 (`phone_bridge`)**: 금지된 웹 크롤링 대신, 안드로이드 `NotificationListenerService`(`PackageFilter`)가 허용된 앱 푸시만(진행 중·그룹 요약·OTP/2FA 보안코드 제외) AWS Lambda 릴레이(`redact.py`)를 거쳐 월간 마크다운(`raw/<channel>/YYYY-MM.md`)으로 정리합니다.
3. **F1 + 모바일 통합 제어 & 플러그인 어댑터 (`f1_tui`, `plugins/`)**: 터미널 통합 피드에서 채팅·합법 공개 RSS·소셜 푸시를 한눈에 보고, 사내/개인 연동은 `ConnectorPlugin` 어댑터로 분리해 코어 오염과 시크릿 유출을 막습니다.
4. **보안 검증**: SSRF(리다이렉트 포함)·경로 탐색·심볼릭 링크·XSS(CSP)·헤더 스푸핑·타이밍 공격 방어, PNG 메타데이터 완전 제거(`0 chunks`), `scripts/security_scan.py` 자동 점검(`0건`) 및 단위테스트를 기본 제공합니다.
