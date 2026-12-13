"""
AI explanation: plain-language triage of scan findings.
Uses Claude if ANTHROPIC_API_KEY is set, otherwise a free local Ollama model.
OWASP/CWE ids and fixes come from a checked table (report.py), not from the model.
"""
import json
import os

import httpx

from report import KB

CLAUDE_MODEL = "claude-sonnet-5-5"
OLLAMA_MODEL = "llama3.2:3b"
OLLAMA_URL = "http://localhost:11434/api/chat"

SYSTEM = """You are a careful application security analyst.
You receive scan findings as JSON. Write the answer in Markdown.
Rules:
1. Cover EVERY finding, one section each, ordered by severity (high first).
2. For each finding explain in simple language what it means and why it matters.
3. Use the fields verified_owasp, verified_cwe and verified_fix EXACTLY as given.
   Never invent or change an OWASP category, a CWE id or a fix.
   If a finding has no verified fields, write 'not mapped' for them.
4. Use only the evidence given. If a finding may be harmless or a false
   positive (for example plain HTTP on localhost), say so.
5. End with a short priority list, highest severity first."""


def with_reference(findings):
    out = []
    for f in findings:
        item = {k: f[k] for k in ("id", "title", "severity", "evidence", "location") if k in f}
        ref = KB.get(f["id"])
        if ref:
            item["verified_owasp"] = ref[0]
            item["verified_cwe"] = ref[1]
            item["verified_fix"] = ref[3]
        out.append(item)
    return out


def analyze(findings, target):
    user_msg = (f"Target: {target}\nFindings (JSON):\n"
                f"{json.dumps(with_reference(findings), indent=2)}")

    if os.environ.get("ANTHROPIC_API_KEY"):
        import anthropic
        client = anthropic.Anthropic()
        msg = client.messages.create(
            model=CLAUDE_MODEL,
            max_tokens=4000,
            system=SYSTEM,
            messages=[{"role": "user", "content": user_msg}],
        )
        return msg.content[0].text

    # Free local option: Ollama
    try:
        r = httpx.post(
            OLLAMA_URL,
            json={
                "model": OLLAMA_MODEL,
                "stream": False,
                "options": {"temperature": 0.2},
                "messages": [
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": user_msg},
                ],
            },
            timeout=900,
        )
    except httpx.ConnectError:
        raise SystemExit("Ollama is not running. Start it with: sudo systemctl start ollama")
    if r.status_code != 200:
        raise SystemExit(f"Ollama error {r.status_code}: {r.text[:300]}")
    return r.json()["message"]["content"]
