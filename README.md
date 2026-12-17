# Your Personal AI Team OS
### Beyond Vibe Coding — This Is Vibe Life. Still Doing a Digital Detox? I Do a Digital Megadose.

> **Wait — which AI CLI is actually the best right now? Claude Code? Codex? Antigravity? Grok? Meta?**
> **Don't pick one. Put all of them into a single group chat, toss a casual sentence like you're vibe coding, and carry your own AI secretary team in your pocket — locked behind your phone's fingerprint.**
>
> *P.S. Still opening Notion or Obsidian? Still tapping calendar widgets and scrolling Telegram news feeds yourself? Stop pulling info — your AI crew reads your day and spoon-feeds only what actually matters right to your front screen.*

---

## The Story in 4 Chapters

### 1. AI CLI Group Chat (Built on CCCC)
> *"Not sure which AI CLI is best? Don't choose — open a group chat with all of them and let the team figure it out."*

Every AI tool has strengths, and the best one changes every month. Built on top of a **CCCC-style multi-agent group chat**, this workspace puts **Claude Code, Codex, Antigravity, Grok, Meta**, and custom CLI helpers into **one shared room**. One reads the context, another writes the draft or code, a third reviews it — and they talk things through before bothering you.

### 2. Ditch the GUI Clicking. Start "Vibe Working" (No Tech Degree Needed)
> *"Stop babysitting ten browser tabs and clicking endless buttons. Just like vibe coding, drop one casual line into one window — and let your AI team handle the work while you relax."*

You shouldn't have to juggle Slack, KakaoTalk, Telegram, email, RSS news, and five different AI windows just to get through a workday. In **one calm terminal room (`f1_tui`)**, work progress, incoming chats, social updates, and legal public RSS digests stream into one clean feed — and you can reply right back from the exact same prompt bar without context-switching.

### 3. Carry Your Own Pocket Secretary Team (Powered by CCCC)
> *"Skip the intimidating buzzwords like 'second brain' or 'agent orchestration.' Simply team up helpers like Muse, Dot, and Pickle with your favorite AI CLIs — and bring your personal assistant crew everywhere on your phone."*
>
> *"Like **Inside Out**, **Elemental**, or **Yumi's Cells** — loyal little allies living in your corner, working and speaking up for your life. Want to actually hear your own 'brain cells' team up and talk back?"*

Under the hood, an allowlisted phone bridge (`phone_bridge`) quietly turns incoming handset alerts into clean notes (dropping noisy banners and OTP/login codes right on your phone before anything leaves your device). You don't need to remember pipelines or vector databases: your assistants simply stay caught up on what matters and travel with you on mobile.

### 4. "Wait… Isn't Giving AI Full Control Dangerous?" (Human-Friendly Safeguards)
> *"Not a chance. Open-source phone bridge + private Tailnet + biometric Passkey guard means no AI can move a single risky step without your fingerprint — and your secretary summarizes every request in plain language first."*

Here is the rule that lets you actually trust an autonomous team: **proposing is free, confirming requires your finger.**
- Whenever an agent wants to send something externally, deploy code, or touch sensitive state, it pauses and emits a tamper-proof (`SHA-256` hash-locked) decision card linking to `m_gate`.
- The agent's own local channel (`local-bot`) is **hard-blocked with `HTTP 403 Forbidden`** — no bot can ever click "Approve" for itself.
- Instead, your assistant explains what it wants to do in plain language on your phone over your private Tailnet, and **only your WebAuthn biometric Passkey (`passkey-net`)** unlocks execution.

---

## See the Real UI in Action (Privacy-Free Demo Data)

### 1. One Window for Vibe Working (`f1_tui`)
![F1 Command Center](assets/screenshots/01-f1-command-center.png)
*Real `f1_tui` capture: team rooms, calendar schedule, and focus helper on the left; color-coded AI group chat (`[TEAM]`), public digests (`[RSS]`), and phone alerts (`[PHONE]`) with hash-locked decision cards in the center; live agent status and animated pixel helpers (`Dot`, `Muse`) on the right.*

### 2. Approve Safely From Your Pocket (`m_gate`)
![Mobile Passkey Gate](assets/screenshots/02-mobile-passkey-gate.png)
*Real mobile web UI capture: team conversation and pending decision pill on the left; plain-English decision options paired with the WebAuthn Passkey verification boundary on the right (`passkey-net` confirms while `local-bot` gets `HTTP 403 Forbidden`).*

### 3. How Messages Flow Without Scraping (`phone_bridge`)
![Architecture and Phone Bridge](assets/screenshots/03-architecture-phone-bridge.png)
*On-device Android `NotificationListenerService` filtering (no scraping, no OTP leaks) feeding a redacted Lambda Markdown relay (`phone_bridge`), `f1_tui` digests, and the human-only `m_gate` Passkey Gate.*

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

Subclass `ConnectorPlugin` from `f1_tui/adapter.py` (see `plugins/example_plugin.py`) and register `plugins.your_plugin:YourPlugin` in `config.json`. Domain-specific tools and credentials stay completely outside core.

### 4. Ergonomic F1 UX, Reservation Filtering & 3-Stage Backup SLA
- **Calm F1 Controls (`f1_tui/ui_behavior.py`)**: `Shift+Enter` inserts newlines without accidental submit (`Enter` sends); feed/prompt scrollbars support mouse-wheel scrolling without shifting focus or triggering text selection; weekly schedule cards omit empty days (collapsing empty weeks to 1 line) so sidebar avatars stay visible while shrinking helper badges gracefully (`30x26` → `22x20` → `11x14` → `11x10`); search (`Ctrl+F`) and compose stay in the center 3-split pane unless manually toggled with `Ctrl+W`.
- **Smart Phone Bridge Filter (`phone_bridge/lambda_bridge/handler.py`, `f1_tui/relax_feed.py`)**: Drops ongoing turn-by-turn navigation banners and OTP/security codes while forwarding high-signal social replies and confirmed/canceled/reminder reservation alerts.
- **3-Stage Assistant Backup (`f1_tui/life_escalation.py`)**: Tracks interactive requests (`0o600`, skipping `brief-*` digests) so unanswered items automatically fail over from `BotA` (4m) → `BotB` (4m) → `LocalFallback` within a 10-minute SLA.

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

## 한국어 스토리 & 소개 (비공대생 · 바이브 워킹 가이드)

> **"바이브 코딩을 넘어선 바이브 라이프 — 아직도 디지털 디톡스 하니? 난 디지털 메가도스한다."**
>
> *P.S. 아직도 노션·옵시디언·구글 캘린더 위젯·텔레그램 뉴스 피드를 직접 뒤지시나요? 매일 알아서 내 니즈에 딱 맞춰 떠먹여 주는 '알잘딱깔센' 비서봇.*

### 1장 — AI CLI 단톡방 (CCCC 기반)
> **"어떤 AI CLI가 제일 좋은지 모르겠다면? 고르지 말고 다 모아 단톡방 차리면 끝."**

Claude Code, Codex, Antigravity, Grok, Meta 등 잘하는 게 다른 AI CLI들을 한 단톡방에 몰아넣었습니다. 혼자 쓰는 게 아니라 AI 팀원끼리 서로 물어보고 크로스체크한 뒤 결과를 올립니다.

### 2장 — GUI 버리고 '바이브 워킹'
> **"GUI 클릭질 그만두고 바이브 코딩하듯 말만 툭 던지면 AI 팀이 알아서 일까지 다 처리하고 꿀빠는 환경."**

창 열 개씩 오가며 복붙할 필요 없이, 한 터미널 화면(`f1_tui`)에서 AI 팀 업무 대화·카톡·텔레그램·SNS/RSS 피드를 한 번에 몰아보고 답장까지 바로 끝냅니다.

### 3장 — 내 비서 '팀' 데리고 다니기 (CCCC 기반)
> **"세컨드 브레인, 에이전트 같은 어려운 용어 몰라도 됩니다. 그냥 Muse · Dot · Pickle 같은 비서 캐릭터와 여러 AI CLI를 묶어 내 전용 비서팀을 꾸려 폰으로 데리고 다닙니다."**
>
> *"〈인사이드 아웃〉처럼, 〈엘리멘탈〉처럼, 〈유미의 세포들〉처럼 — 내 편에서 함께 고민하고 움직이는 내 삶의 진정한 우군들. 내 안의 세포들의 목소리를 직접 듣고 싶다면?"*

허용된 폰 알림만 단말에서 OTP/인증번호를 걸러 깔끔하게 정리해 두기 때문에(`phone_bridge`), 복잡한 설정이나 크롤링 없이 비서팀이 내 맥락을 챙겨 모바일로 이어줍니다.

### 4장 — "AI한테 전권 줬다가 큰일 나는 거 아냐?"
> **"절대 아님! 오픈소스 폰 앱 + 프라이빗 Tailnet + 패스키(지문) 가드라 위험·민감 작업은 내 지문 없인 한 줄도 못 움직이고, 비서가 알기 쉽게 말로 딱 정리해 보고합니다."**

로컬 봇 채널(`local-bot`)에서 들어오는 승인 요청은 헤더를 조작해도 무조건 `HTTP 403`으로 막히며, 오직 분리된 패스키 게이트(`m_gate`, `passkey-net`)에서 내 지문 인증을 통과한 SHA-256 해시 잠금 작업만 실행됩니다.

### 새로 추가된 핵심 패턴 (F1 UX · 노이즈 필터 · 3단계 백업)
- **F1 편의성 (`f1_tui/ui_behavior.py`)**: `Shift+Enter` 줄바꿈(일반 `Enter`만 전송), 채팅/프롬프트 스크롤바 + 선택 없는 마우스 휠 스크롤, 빈 날 생략 주간 일정표 + 소형 세포/헬퍼 티어(`11x14`/`11x10`) 유도리 사이드바, `Ctrl+F` 검색·작성창 기본 3분할(수동 `Ctrl+W` 시에만 확장).
- **푸시 노이즈 필터 (`phone_bridge/lambda_bridge/handler.py`, `f1_tui/relax_feed.py`)**: OTP·인증번호 및 진행 중 상단바/길안내 도배를 걸러내고 예약 확정·취소·리마인드와 소셜 핵심 알림만 피드에 올립니다.
- **3단계 생활 백업 (`f1_tui/life_escalation.py`)**: 일일 자동 브리프(`brief-*`)를 제외한 요청을 `BotA`(4분 무응답) → `BotB`(추가 4분) → `LocalFallback`으로 자동 넘겨 10분 이내 응답을 보장합니다(`0600` 상태 저장).
