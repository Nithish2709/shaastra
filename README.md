# SHAASTRA 2027 — Agent 2 (Investigate Agent) Backend

Backend library and CLI for **Agent 2 (Investigate Agent)** of the SHAASTRA 2027 Self-Healing Platform, built with Python 3.11+ and Pydantic v2.

- Reads Agent 1's normalized observation JSON.
- Tests competing failure hypotheses against local read-only fixture files using YAML playbooks.
- Builds a chronological timeline and dependency/blast-radius graph.
- Quarantines prompt-injection text and redacts secrets/PII before writing outputs or traces.
- Writes an investigation package JSON for Agent 3 (`out/<run_id>_investigate_loop<N>.json`) and an append-only JSONL trace (`traces/<trace_id>_investigate_loop<N>.jsonl`).
- Purely rule-based with no LLM or network calls.

## Installation

```bash
pip install -r requirements.txt
```

## Usage

Run loop 0 (initial investigation):

```bash
python -m investigate_agent.agent --input investigate_agent/fixtures/agent1_input.json --out out/ --loop 0
```

Run loop 1 (targeted retry, skipping previously rejected hypotheses):

```bash
python -m investigate_agent.agent --input investigate_agent/fixtures/agent1_input.json --out out/ --loop 1 --focus-directive targeted_retry
```

## Running Tests

```bash
pytest
```

## Adding a New Playbook

Drop a new YAML file into `investigate_agent/playbooks/<playbook_id>.yaml` with `failure_class`, `default_window_minutes`, and `hypotheses` (each with `id`, `statement`, `focus_area`, and `checks`). No code changes are required.
