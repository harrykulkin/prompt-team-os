# Personal AI Team OS — design example (unverified)

> **Status: example code, not a working product. Do not use it to protect anything real.**
> **`m_gate` does not verify passkeys yet.** `PasskeyGateAuth.verify_assertion` accepts any non-empty credential id and signature. There is no registration or login route and no approve button.

A sketch of one idea: several AI agents propose work, and a human confirms risky actions from a separate channel.

## What is actually here

| Path | What it is | State |
|---|---|---|
| `m_gate/` | Decision/exec stores with SHA-256 digest checks, a small HTTP server, a local-bot vs passkey-net channel split | Passkey verification is a placeholder; not runnable from the command line |
| `f1_tui/` | Building blocks for a terminal client (config, plugin loader, feed filtering, layout helpers) | No interactive screen yet; only `--smoke` runs |
| `phone_bridge/` | Android notification filter sources and a Lambda relay example | No Android build files; not verified on a device |
| `scripts/security_scan.py` | Pre-publish scan for secrets and private addresses | Runs |

## What you can run today

```bash
git clone https://github.com/harrykulkin/prompt-team-os.git
cd prompt-team-os
python3 -m unittest discover -s tests
python3 -m f1_tui.app --smoke
python3 scripts/security_scan.py .
```

The tests cover the placeholder behaviour. Passing them does **not** mean the gate is secure.

## 한국어

여러 AI 에이전트가 일을 제안하고, 위험한 작업은 사람이 별도 채널에서 확인하는 구조를 정리한 **예제 코드**입니다. 아직 돌아가는 제품이 아닙니다.

- **패스키 검증이 아직 없습니다.** 아무 문자열이나 통과하므로 실제 보호에 쓰지 마세요.
- 등록·로그인 경로, 승인 버튼, 터미널 화면이 없습니다.
- 지금 되는 것은 위의 시험, `--smoke`, 노출 점검 스크립트뿐입니다.

## License

MIT
