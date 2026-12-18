"""The approval page. All stored text is HTML-escaped; the script is served from /gate.js."""
from __future__ import annotations

import html
from typing import Any


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _button(kind: str, item_id: str, digest: str, option: str, label: str) -> str:
    return (f'<button data-kind="{kind}" data-id="{_e(item_id)}" data-digest="{_e(digest)}" '
            f'data-option="{_e(option)}">{_e(label)}</button>')


def render_page(decisions: list[dict[str, Any]], execs: list[dict[str, Any]]) -> str:
    cards = []
    for d in decisions:
        buttons = "".join(_button("decision", d["id"], d["content_hash"], o, "Approve " + o) for o in d["options"])
        cards.append(f'<section><h2>{_e(d["title"])}</h2><p>id {_e(d["id"])} · from {_e(d.get("created_by", ""))}</p>'
                     f'<code>sha256 {_e(d["content_hash"])}</code><div>{buttons}</div></section>')
    for x in execs:
        cards.append(f'<section><h2>{_e(x["action"])} → {_e(x["target"])}</h2><p>{_e(x["summary"])}</p>'
                     f'<code>sha256 {_e(x["digest"])}</code><div>{_button("exec", x["id"], x["digest"], "", "Approve")}</div></section>')
    return ('<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>Passkey gate</title><style>body{font-family:sans-serif;max-width:640px;margin:auto;padding:12px}'
            'section{border:1px solid #ccc;border-radius:10px;padding:12px;margin:10px 0}code{word-break:break-all;font-size:11px}'
            'button{padding:12px;margin:8px 8px 0 0;font-size:16px}</style></head><body><h1>Passkey Decision Gate</h1>'
            '<p id="msg"></p>' + ("".join(cards) or "<p>Empty</p>") +
            '<details><summary>Register a passkey</summary><p>Enter the one-time code printed by the server.</p>'
            '<input id="code" inputmode="numeric" autocomplete="off"><button id="register">Register</button></details>'
            '<script src="/gate.js"></script></body></html>')


PAGE_JS = """'use strict';
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
const bin = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const msg = t => { document.getElementById('msg').textContent = t; };
async function post(path, body) {
  const r = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  const j = await r.json();
  if (!j.ok) throw new Error(j.error);
  return j;
}
document.getElementById('register').addEventListener('click', async () => {
  try {
    const code = document.getElementById('code').value.trim();
    const o = (await post('/api/passkey/register/options', {code})).options;
    const c = await navigator.credentials.create({publicKey: {...o, challenge: bin(o.challenge), user: {...o.user, id: bin(o.user.id)},
      excludeCredentials: (o.excludeCredentials || []).map(k => ({...k, id: bin(k.id)}))}});
    await post('/api/passkey/register', {code, credential: {id: c.id, rawId: b64(c.rawId), type: c.type,
      response: {clientDataJSON: b64(c.response.clientDataJSON), attestationObject: b64(c.response.attestationObject)}}});
    msg('Passkey registered.');
  } catch (e) { msg('Registration failed: ' + e.message); }
});
for (const button of document.querySelectorAll('button[data-kind]')) {
  button.addEventListener('click', async () => {
    try {
      const o = (await post('/api/approve/options', {...button.dataset})).options;
      const c = await navigator.credentials.get({publicKey: {...o, challenge: bin(o.challenge),
        allowCredentials: o.allowCredentials.map(k => ({...k, id: bin(k.id)}))}});
      await post('/api/approve', {credential: {id: c.id, rawId: b64(c.rawId), type: c.type, response: {
        clientDataJSON: b64(c.response.clientDataJSON), authenticatorData: b64(c.response.authenticatorData),
        signature: b64(c.response.signature)}}});
      button.closest('section').remove();
      msg('Approved.');
    } catch (e) { msg('Not approved: ' + e.message); }
  });
}
"""
