# SHAASTRA 2027 — Self-Healing Platform Backends

Python 3.11+ / Pydantic v2 backend libraries and CLIs for:
- **Agent 2 (`investigate_agent`)** — read-only rule-based investigation over local fixtures.
- **Agent 3 (`diagnose_agent`)** — diagnosis and human-approval package generator using Groq (with offline rule-based fallback).

## Installation

```bash
pip install -r requirements.txt
```

For Agent 3 with Groq, copy `.env.example` to `.env` and set `GROQ_API_KEY`, `GROQ_MODEL`, and `GROQ_TIMEOUT_SECONDS`.

## Agent 2 — Investigate Agent

```bash
python -m investigate_agent.agent --input investigate_agent/fixtures/agent1_input.json --out out/ --loop 0
python -m investigate_agent.agent --input investigate_agent/fixtures/agent1_input.json --out out/ --loop 1 --focus-directive targeted_retry
```

Adding a new playbook YAML under `investigate_agent/playbooks/<playbook_id>.yaml` requires no code changes.

## Agent 3 — Diagnose & Approval Agent

With Groq (falls back to offline automatically if `GROQ_API_KEY` or `GROQ_MODEL` is unset):

```bash
python -m diagnose_agent.agent --input fixtures/agent2_output.json --out out/ --provider groq
```

Explicit offline mode:

```bash
python -m diagnose_agent.agent --input fixtures/agent2_output.json --out out/ --provider offline
```

Outputs:
- `out/<incident_id>_approval.json`
- `out/<incident_id>_approval.md` (rendered strictly from the JSON package)
- `traces/<trace_id>_diagnose.jsonl`

## Running Tests

```bash
pytest -v
```
