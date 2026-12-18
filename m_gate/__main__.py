"""python3 -m m_gate  — run the human gate and the local-bot listener."""
from __future__ import annotations

import argparse
import threading

from m_gate.auth import PasskeyGateAuth
from m_gate.server import create_server
from m_gate.store import DecisionStore, ExecQueueStore


def main() -> int:
    p = argparse.ArgumentParser(prog="m_gate")
    p.add_argument("--state", default=".m_gate_state", help="directory for queue and credential files")
    p.add_argument("--port", type=int, default=8787, help="human gate port")
    p.add_argument("--bot-port", type=int, default=8788, help="listener agents submit to; it cannot approve")
    p.add_argument("--rp-id", default="localhost")
    p.add_argument("--origin", default="", help="exact browser origin, default http://localhost:<port>")
    p.add_argument("--enroll", action="store_true", help="print a one-time code to register a passkey")
    p.add_argument("--demo", action="store_true", help="queue one sample decision")
    a = p.parse_args()
    decisions, execs = DecisionStore(a.state), ExecQueueStore(a.state)
    auth = PasskeyGateAuth(a.state, rp_id=a.rp_id, origin=a.origin or f"http://localhost:{a.port}")
    if a.demo:
        decisions.create("demo-1", "Publish the sample report?", ["A", "B"])
    if a.enroll or not auth.registered:
        print(f"Enrollment code (10 minutes, one passkey): {auth.new_enroll_code()}", flush=True)
    servers = [create_server("127.0.0.1", port, decision_store=decisions, exec_store=execs, auth=auth, channel=ch)
               for port, ch in ((a.port, "passkey-net"), (a.bot_port, "local-bot"))]
    threading.Thread(target=servers[1].serve_forever, daemon=True).start()
    print(f"Gate: {auth.origin}/gate/decide   bot listener: http://127.0.0.1:{a.bot_port}", flush=True)
    try:
        servers[0].serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
