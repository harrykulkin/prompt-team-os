# Personal AI Team OS — design example (unverified)

> **Status: example code, not a finished product.** Passkey signatures in `m_gate` are verified with [py_webauthn](https://github.com/duo-labs/py_webauthn), but the code has had no independent security review.

A sketch of one idea: several AI agents propose work, and a human confirms risky actions from a separate channel.

## Try the passkey gate

```bash
git clone https://github.com/harrykulkin/prompt-team-os.git
cd prompt-team-os
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 -m m_gate --demo
```

Open `http://localhost:8787/gate/decide` (use `localhost`, not `127.0.0.1`), register a passkey with the code printed in the terminal, then approve the sample decision. Agents submit actions to `http://127.0.0.1:8788/api/exec/request`; that listener cannot approve.

For a phone you need HTTPS in front of the gate, with `--rp-id your-host --origin https://your-host`.

## How approval works

- Each approval needs a new signature with user verification (fingerprint, face or PIN).
- The challenge is bound to one item and its SHA-256 digest, works once and expires after two minutes.
- There is no reusable approval session.
- Registration needs the one-time code from the server terminal.

## Limits

- **Run the gate under a different OS user or machine than your agents.** A process with the same user can edit the credential file (taking effect after a restart), the queue files or the code itself.
- Approving only records the decision. Nothing is executed; wiring that up is yours.
- No passkey removal UI: delete `credentials.json` in the state directory and restart.
- `f1_tui/` has no interactive screen yet (only `--smoke`). `phone_bridge/` has no Android build files and was not verified on a device.

## Tests

```bash
python3 -m unittest discover -s tests
python3 scripts/security_scan.py .
```

## 한국어

여러 AI 에이전트가 일을 제안하고, 위험한 작업은 사람이 패스키(지문)로 확인하는 구조의 **예제 코드**입니다. 완성된 제품이 아니며 독립 보안 검토를 받지 않았습니다.

- 위 명령으로 게이트를 띄워 패스키 등록과 승인을 직접 해 볼 수 있습니다.
- **게이트는 에이전트와 다른 OS 계정이나 다른 PC에서 돌리세요.** 같은 계정이면 에이전트가 파일이나 코드를 바꿀 수 있습니다.
- 승인은 기록만 하며 실제 실행은 연결하지 않았습니다. 터미널 화면(`f1_tui`)은 아직 없습니다.

## License

MIT
