#!/usr/bin/env python3
"""Pre-publish security & leak scanner for public starter templates.

Scans text files for:
- API tokens / private keys
- Tailscale CGNAT IPs (RFC 6598 range) and .ts.net hostnames
- Hardcoded /home/<user>/ or /Users/<user>/ paths
- AWS ARN 12-digit account IDs
- Hardcoded secret assignments
- Optional custom blocklist patterns via `--deny-file <path>`

Never prints matched secret values; reports only file:line:rule.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import struct
import sys

SKIP_DIRS = {".git", "__pycache__", ".venv", "build", ".gradle", ".idea"}
TEXT_EXTS = {
    ".py", ".java", ".kt", ".sh", ".json", ".md", ".txt", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".example", ".xml", ".kts", ".html", ".js",
}
SAFE_PLACEHOLDER_HOSTS = {"localhost", "example.com", "example.org"}

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("api_token_or_key", re.compile(r"\b(?:sk-|ghp_|gho_|AKIA|AIza|xox[baprs]-)[A-Za-z0-9_\-]{12,}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("tailscale_ip", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("tailscale_dns", re.compile(r"\b[A-Za-z0-9-]+\.tail[0-9a-f]+\.ts\.net\b", re.I)),
    ("aws_arn_account_id", re.compile(r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:")),
    ("hardcoded_user_home", re.compile(r"/(?:home|Users)/(?!user\b|example\b|<)[a-zA-Z0-9._-]+/")),
    ("secret_literal_assignment", re.compile(r"""(?i)\b(?:password|passwd|api_key|hmac_secret|shared_key)\s*=\s*["'](?!replace-with|<)[A-Za-z0-9+/=_\-]{16,}["']""")),
]


_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_FORBIDDEN_CHUNKS = {b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"}


def scan_png_metadata(path: Path) -> list[str]:
    """Return names of any non-pixel metadata chunks embedded in a PNG file."""
    data = path.read_bytes()
    if not data.startswith(_PNG_SIG):
        return ["invalid_png_signature"]
    pos = 8
    found: list[str] = []
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        if ctype in _PNG_FORBIDDEN_CHUNKS:
            found.append(ctype.decode("ascii", errors="replace"))
        pos += 12 + length
        if ctype == b"IEND":
            break
    return found


def _is_scannable(path: Path) -> bool:
    if path.name in (".env.example", ".gitignore", "LICENSE", "README.md"):
        return True
    return path.suffix.lower() in TEXT_EXTS or path.name.endswith(".example.sh")


def load_deny_patterns(deny_file: str | Path | None) -> list[tuple[str, re.Pattern[str]]]:
    if not deny_file:
        return []
    out: list[tuple[str, re.Pattern[str]]] = []
    for idx, line in enumerate(Path(deny_file).read_text(encoding="utf-8").splitlines(), 1):
        term = line.strip()
        if not term or term.startswith("#"):
            continue
        out.append((f"deny_list_line_{idx}", re.compile(re.escape(term), re.I)))
    return out


def scan_directory(root: str | Path, *, deny_file: str | Path | None = None) -> list[dict[str, object]]:
    base = Path(root).resolve()
    rules = RULES + load_deny_patterns(deny_file)
    findings: list[dict[str, object]] = []

    for cur, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(cur) / fn
            rel = str(p.relative_to(base))
            if p.suffix.lower() == ".png":
                for meta in scan_png_metadata(p):
                    findings.append({"file": rel, "line": 0, "rule": f"png_metadata_{meta}"})
                continue
            if not _is_scannable(p):
                continue
            try:
                content = p.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for lineno, line in enumerate(content.splitlines(), 1):
                for rule_name, rx in rules:
                    if rx.search(line):
                        findings.append({"file": rel, "line": lineno, "rule": rule_name})
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target", nargs="?", default=".", help="Directory to scan")
    ap.add_argument("--deny-file", default=None, help="Optional local newline-delimited blocklist file")
    args = ap.parse_args(argv)

    findings = scan_directory(args.target, deny_file=args.deny_file)
    report = {"target": str(Path(args.target).resolve()), "findings_count": len(findings), "findings": findings}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
