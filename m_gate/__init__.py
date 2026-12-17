"""Generic WebAuthn passkey & exec approval gate."""

from m_gate.auth import PasskeyGateAuth
from m_gate.server import create_server
from m_gate.store import DecisionStore, ExecQueueStore

__all__ = ["DecisionStore", "ExecQueueStore", "PasskeyGateAuth", "create_server"]
