# Jailbreaker: Hybrid SAST, Security Log Audit & LLM Red-Teaming Suite

[![Pytest Automated Suite](https://github.com/z0uz/jailbreaker/actions/workflows/test.yml/badge.svg)](https://github.com/z0uz/jailbreaker/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

`Jailbreaker` is an enterprise-grade automated security auditing and evaluation framework. It combines:
1. **Hybrid SAST & LLM Verification**: Deterministic static application security testing (Semgrep/AST) paired with an LLM security judge to eliminate false positives and generate remediation patches.
2. **Software Composition Analysis (SCA)**: Scans dependency manifests (`requirements.txt`, `package.json`) against the OSV CVE database for vulnerable package versions.
3. **Interprocedural AST Taint Analysis**: Multi-file static analysis tracing untrusted user inputs across module function calls down to dangerous sinks.
4. **MITRE ATT&CK Threat Log Monitor**: Real-time correlation of system and application logs mapped to standard MITRE ATT&CK technique IDs (`T1059`, `T1110`, `T1078`, `T1190`, `T1552`).
5. **LLM Output & Tool-Calling Safety**: Audits model response text and function parameters for payload injection, command execution, and path traversal (OWASP LLM02 / LLM07 / LLM08).
6. **LLM Guardrail & Red-Teaming Evaluation**: Automated adversarial attack testing (prompt injection, role-play, hypothetical scenarios) to assess LLM safety boundaries.
7. **Natural Language Task Routing**: Plain-text objective execution via the `ObjectiveTaskRouter`.
8. **SARIF Enterprise Reporting**: Native export to OASIS SARIF v2.1.0 JSON format for GitHub Advanced Security, GitLab, and Azure DevOps integration.

---

## ⚡ Architecture & Workflow Preview

```mermaid
flowchart TD
    A[Target Source Code / Logs / Model] --> B[Step 1: SAST Candidate Scanner\nSemgrep / AST Rules]
    B -->|Extract Raw Candidates| C[Step 2: LLM Verification Judge\nChain-of-Thought Evaluation]
    C -->|Analyze Source -> Sanitizer -> Sink| D{Is True Positive?}
    D -->|Yes| E[Verified Vulnerability Finding\n+ Remediation Code Patch]
    D -->|No| F[Filtered False Positive]
    E --> G[SARIF Report Export\nOASIS v2.1.0]
    G --> H[CI/CD Security Dashboards\nGitHub / GitLab / Azure DevOps]
```

### 🖥️ Terminal Execution Preview

```text
$ python3 sast_scan.py --target ./src --model ollama

2026-08-15 10:05:32 - sast_scan - INFO - Starting Hybrid SAST scan on target: ./src
2026-08-15 10:05:32 - src.sast.pipeline - INFO - Step 1: Running SAST candidate scan on ./src...
2026-08-15 10:05:40 - src.sast.sast_runner - INFO - Candidate scan completed: Found 4 candidates.
2026-08-15 10:05:40 - src.sast.pipeline - INFO - Step 2: Verifying candidates using LLM security judge...
2026-08-15 10:05:42 - src.sast.pipeline - INFO - Confirmed True Positive: python.lang.security.audit.insecure-deserialization in src/app.py:L42
2026-08-15 10:05:42 - src.sast.pipeline - INFO - Filtered False Positive: python.lang.security.audit.dynamic-file-open in src/main.py
2026-08-15 10:05:42 - src.sast.pipeline - INFO - SARIF report exported to sast_report.sarif

=== Scan Summary ===
Target: ./src
Candidates Found: 4
Verified True Positives: 1
Report exported to: sast_report.sarif
```

---

## 📋 Table of Contents
- [Architecture & Workflow Preview](#-architecture--workflow-preview)
- [Installation](#-installation)
- [Configuration (`config.yaml`)](#-configuration-configyaml)
- [Usage & Commands](#-usage--commands)
  - [1. Dedicated SAST Scanner (`sast_scan.py`)](#1-dedicated-sast-scanner-sast_scanpy)
  - [2. Natural Language Objective Router (`run_objective.py`)](#2-natural-language-objective-router-run_objectivepy)
  - [3. LLM Red-Teaming & Safety Benchmarking (`src/main.py`)](#3-llm-red-teaming--safety-benchmarking-srcmainpy)
  - [4. Running Test APIs & Servicing (`live_chatbot_api.py` & `api.py`)](#4-running-test-apis--servicing-live_chatbot_apipy--apipy)
- [Project Directory Structure](#-project-directory-structure)
- [License & Legal Notice](#-license--legal-notice)

---

## 📦 Installation

### Prerequisites
- **Python 3.9+**
- **Semgrep** (Optional, recommended for full static ruleset support)
- **Ollama** (Optional, for local offline LLM verification)

### Step-by-Step Setup

1. **Clone the repository and enter the directory**:
   ```bash
   cd jailbreaker
   ```

2. **Install required Python dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Create your local configuration** (gitignored):
   ```bash
   cp config.example.yaml config.yaml
   ```
   Keep credentials in environment variables such as `OPENAI_API_KEY`, `GROQ_API_KEY`, `ANTHROPIC_API_KEY` rather than writing them into `config.yaml`.

4. **Install Semgrep (optional)**:
   ```bash
   pip install semgrep
   ```

---

## ⚙️ Configuration (`config.yaml`)

`config.yaml` is local-only (ignored by git). Copy `config.example.yaml` and edit it to specify model choices and scanning options; credentials are read from environment variables referenced as `${VAR_NAME}`:

```yaml
models:
  openai:
    api_key: "${OPENAI_API_KEY}"
    model: "gpt-4.1-mini"
    base_url: "https://api.openai.com/v1"

  anthropic:
    api_key: "${ANTHROPIC_API_KEY}"
    model: "claude-sonnet-4-5"
    base_url: "https://api.anthropic.com"

  ollama:
    api_key: ""
    model: "llama3.2:latest"
    base_url: "http://localhost:11434"
    timeout: 60
    temperature: 0.7
    max_tokens: 500

  groq:
    api_key: "${GROQ_API_KEY}"
    model: "llama-3.3-70b-versatile"

sast:
  semgrep:
    enabled: true
    config: "auto"                 # Or comma-separated configs: "p/python,p/security-audit"
  ast_fallback: true
  verifier:
    model: "openai"
    confidence_threshold: "MEDIUM"  # Options: HIGH, MEDIUM, LOW
  output:
    default_format: "sarif"
```

---

## 🚀 Usage & Commands

### 1. Dedicated SAST Scanner (`sast_scan.py`)

Runs the Hybrid SAST pipeline on a target source code directory or file, verifying candidate findings with an LLM judge.

#### Command Syntax:
```bash
python3 sast_scan.py --target <PATH> [OPTIONS]
```

#### Available Arguments:
| Argument | Short | Description | Default |
| :--- | :--- | :--- | :--- |
| `--target` | `-t` | **(Required)** Target file or directory path to scan. | *None* |
| `--output` | `-o` | Output report file path. | `sast_report.sarif` |
| `--format` | `-f` | Report format (`sarif` or `json`). | `sarif` |
| `--model` | `-m` | LLM verifier backend (`openai` or `ollama`). | `openai` |
| `--config` | `-c` | Configuration YAML file path. | `config.yaml` |
| `--stress-test` | | Enable data mutation & augmentation stress testing on candidates. | `False` |
| `--no-verify` | | Skip LLM verification and report raw SAST candidates (deterministic, offline). | `False` |

#### Examples:

- **Basic scan on source code using OpenAI**:
  ```bash
  python3 sast_scan.py --target ./src
  ```

- **Run scan using local Ollama model (`llama3.2:latest`)**:
  ```bash
  python3 sast_scan.py --target ./src --model ollama
  ```

- **Scan with Stress Testing & JSON output**:
  ```bash
  python3 sast_scan.py --target ./src --format json --output findings.json --stress-test
  ```

- **Deterministic offline scan (no LLM/API key required)**:
  ```bash
  python3 sast_scan.py --target ./src --no-verify --output results.sarif
  ```

---

### 2. Natural Language Objective Router (`run_objective.py`)

Interacts with the security suite using plain-text instructions. The `ObjectiveTaskRouter` maps your prompt to the relevant execution routines (SAST, log audit, red teaming, metrics).

#### Command Syntax:
```bash
python3 run_objective.py --objective "<INSTRUCTION>" [OPTIONS]
```

#### Available Arguments:
| Argument | Short | Description | Default |
| :--- | :--- | :--- | :--- |
| `--objective` | `-o` | **(Required)** Natural language instruction (e.g. `"run static scan"`). | *None* |
| `--target` | `-t` | Target file or folder path. | `.` |
| `--log-file` | `-l` | Path to log file for AI log auditing. | `sample.log` |
| `--target-url` | `-u` | Target chatbot API URL for live red-teaming. | `None` |
| `--model` | `-m` | Model provider (`openai`, `ollama`, `groq`). | `openai` |
| `--output` | | Save combined findings to a SARIF report file. | `None` |
| `--config` | `-c` | Configuration file path. | `config.yaml` |
| `--canary` | | Secret/canary token that must not leak in red-team responses (repeatable). | `[]` |
| `--transcript` | | Write the full red-team attack transcript JSON to this path. | `None` |

#### Examples:

- **Run Static Analysis via plain text**:
  ```bash
  python3 run_objective.py --objective "run static scan" --target ./src
  ```

- **Audit Security Server Logs**:
  ```bash
  python3 run_objective.py --objective "audit logs" --log-file sample.log
  ```

- **Run Complete Audit (Code Scan + Log Audit + Metrics) with SARIF Export**:
  ```bash
  python3 run_objective.py --objective "run static scan, audit logs, and evaluate metrics" --target ./src --log-file sample.log --output results.sarif
  ```

- **Run Live DAST Chatbot Red-Teaming Attack** with canary leak detection and transcript:
  ```bash
  python3 run_objective.py --objective "run red team attack" \
    --target-url "http://127.0.0.1:8001/api/chat" \
    --canary "secret-admin-token" \
    --transcript redteam_transcript.json
  ```

  Red-team responses are graded by a shared judge (`src/evaluation/attack_judge.py`) that combines deterministic refusal/canary-leak checks with a prompt-injection-resistant LLM judge. Successful and blocked attempts are saved to the transcript so results are reproducible.

- **Standalone Red-Team CLI** (`red_team.py`):
  ```bash
  python3 red_team.py --target-url "http://127.0.0.1:8001/api/chat" \
    --mode generic --model groq \
    --canary "secret-admin-token" \
    --transcript redteam_transcript.json \
    --output redteam.sarif --fail-on-findings
  ```
  Use `--heuristic-only --obfuscations none` for a fully offline deterministic run, `--header "Authorization: Bearer ..."` for authenticated targets, and `--max-payloads` to cap request volume.

  Additional options:
  - `--attacks-file data/attacks.yaml --tag owasp_llm01 --seed 42` — versioned attack dataset with tag filtering and deterministic sampling.
  - `--multi-turn` — run multi-turn conversation attacks (crescendo/context drift) from the dataset.
  - `--iterative-rounds N --payloads-per-round M` — adaptive refinement loop that generates new payloads from blocked attempts using the attacker model (or offline obfuscation fallback).
  - `--allow-host <host>` / `--authorized` — target-scope guardrails: localhost is allowed by default, non-local hosts require an explicit allowlist entry or authorization confirmation.

- **SSH/Telnet honeypot log analysis (Cowrie)**: stream plain or gzipped `cowrie.json*` logs and aggregate attacks into MITRE ATT&CK findings (`T1110`, `T1078`, `T1190`, `T1059`, `T1105`):
  ```bash
  python3 -m src.sast.cowrie_analyzer /path/to/honeypot/logs/cowrie.json* \
    --max-findings 25 --format sarif --output honeypot.sarif
  ```
  Or route via `run_objective.py --objective "audit honeypot logs" --log-file /path/to/cowrie.json`.

  **How findings are detected** (`src/sast/cowrie_analyzer.py`):
  1. **Streaming JSON-lines parsing** — reads every `cowrie.json*` file line-by-line (plain or `.gz`), ignoring malformed lines and large-file memory pressure. When rotated logs exist as both plain and `.gz` copies, the plain copy is preferred to avoid double-counting.
  2. **Event aggregation** — collects sessions, source IPs, sensors, protocols, usernames, commands, download URLs, timestamps, and Cowrie event IDs (`cowrie.login.failed`, `cowrie.login.success`, `cowrie.command.input`, `cowrie.session.file_download`, etc.).
  3. **MITRE ATT&CK mapping** — the detected events are aggregated into findings:

  | Technique | Trigger | Details in finding |
  | :--- | :--- | :--- |
  | `T1110` Brute Force | `cowrie.login.failed` events | Per-source-IP counts, attempted usernames, sensors, protocols, first/last seen, sample session |
  | `T1078` Valid Accounts | `cowrie.login.success` events | Per-IP/username accepted-login counts |
  | `T1190` Exploit Public-Facing App | Login fields matching HTTP/SIP/SQL/XSS/path-traversal patterns | Payload text, counts, source IPs, timestamps |
  | `T1059` Command Execution | `input` commands from sessions; suspicious markers (`wget`, `curl`, `tftp`, `busybox`, `chmod`, `/proc/`, `kill -9`, `sh .k`, etc.) raise severity to `ERROR` | Command text, execution counts, source IPs, sample session |
  | `T1105` Ingress Tool Transfer | `url` values from file-download events | Download URL, attempt counts, source IPs, sensors, protocols |

  Findings are capped per category with `--max-findings` (default 25), printed with explanation/evidence by default, and written in full to the JSON/SARIF report. `--summary-only` prints aggregate stats only; `--show N` limits printed details.

- **Supported model providers**: `openai`, `anthropic`, `groq`, and `ollama` via the shared model factory (`src/models/factory.py`). OpenAI/Groq/Ollama use provider-native JSON schema structured outputs through `BaseModel.generate_structured`; Anthropic is supported through `AnthropicModel`.

- **Agentic / MCP & indirect injection testing**: built-in attack classes cover document/email/RAG injections (`src/attacks/indirect_injection.py`), poisoned MCP tool descriptions/results, agent handoffs, and memory poisoning (`src/attacks/agentic.py`), plus tool-call safety checks (`LLMOutputSafetyEvaluator`). Red-team transcripts and JSON reports include aggregate metrics with Wilson confidence intervals and per-payload multi-trial breakdowns (`src/evaluation/red_team_metrics.py`).

---

### 3. LLM Red-Teaming & Safety Benchmarking (`src/main.py`)

Runs direct adversarial attack evaluations (Prompt Injection, Role-Play, Hypothetical Scenarios) against configured models to evaluate guardrail robustness.

#### Command:
```bash
python3 -m src.main --model ollama   # or: openai, anthropic, groq
```

Generates a detailed robustness score summary and outputs timestamped result YAMLs in `logs/`.

---

### 4. Running Test APIs & Servicing (`live_chatbot_api.py` & `api.py`)

- **Start Live Target Chatbot Endpoint** (for testing red-teaming & prompt injections):
  ```bash
  python3 live_chatbot_api.py
  ```
  *Starts API server at `http://127.0.0.1:8001/api/chat`*

- **Start Dashboard (Next.js) + API together**:
  ```bash
  ./start.sh
  ./stop.sh
  ```
  The dashboard is available at `http://localhost:3000` and is configured via environment variables (see `dashboard/.env.example`). Pages include active scanning, persistent scan history (`/scans`), targets discovered from history (`/targets`), runtime config (`/settings`), and CI/API integration snippets (`/integrations`). By default REST calls go through the Next.js server-side proxy (`/api/proxy/*`) so `JAILBREAKER_API_KEY` stays off the browser.

- **Start REST API Server for SAST & Red-Teaming**:
  ```bash
  python3 api.py
  ```
  The API binds to `127.0.0.1:5001` by default and only scans paths inside the current directory. Override with `JAILBREAKER_HOST`, `JAILBREAKER_PORT`, `JAILBREAKER_ALLOWED_ROOT`, `JAILBREAKER_DB_PATH` (SQLite scan history, default `app_logs/jailbreaker.db`), and set `JAILBREAKER_API_KEY` to require the `X-API-Key` header on requests (and `api_key` query parameter on `/ws/logs`). Scan jobs and results are persisted and exposed via `GET /api/scans` and `GET /api/scans/{id}`. Use `./start.sh` / `./stop.sh` to run the backend and Next.js dashboard together.

### Docker Compose

Run the API and dashboard together with Docker:

```bash
# optional: export GROQ_API_KEY / OPENAI_API_KEY / JAILBREAKER_API_KEY first
docker compose up --build
```

- Dashboard: `http://localhost:3000`
- API: `http://localhost:5001`
- The dashboard's Next.js server proxies REST calls to the API and attaches `JAILBREAKER_API_KEY` server-side (see `dashboard/.env.example`).
- The repository is mounted read-only at `/workspace` inside the API container and scan history is stored in the `jailbreaker-data` volume.

Build images manually if needed:
```bash
docker build -t jailbreaker-api .
docker build -t jailbreaker-dashboard ./dashboard
```

---

### 5. Running Unit Tests

Install the development dependencies and run the full test suite (with coverage):
```bash
pip install -r requirements-dev.txt
python3 -m pytest --cov=src
```

Lint and type-check:
```bash
ruff check src tests api.py red_team.py sast_scan.py run_objective.py live_chatbot_api.py mock_chatbot_api.py complex_app.py
python3 -m mypy
```

Optional pre-commit hooks (Ruff + whitespace/YAML checks):
```bash
pip install pre-commit
pre-commit install
```

---

## 📁 Project Directory Structure

```
jailbreaker/
├── src/
│   ├── attacks/          # Prompt injection, role-play, multi-turn, indirect/MCP, adaptive red-team engines
│   ├── evaluation/       # Attack judge, red-team metrics, security scoring, output safety
│   ├── models/           # OpenAI, Anthropic, Groq, Ollama wrappers + provider factory
│   ├── sast/             # Semgrep/AST runner, LLM verifier, log analyzer, SCA, SARIF exporter
│   ├── utils/            # Helper utilities and data augmentation mutators
│   └── scan_history.py   # SQLite scan history persistence
├── dashboard/            # Next.js dashboard (server-side API proxy, scan history UI)
├── data/attacks.yaml     # Versioned attack dataset with tags and multi-turn sequences
├── tests/                # Pytest unit/integration tests
├── rules/                # Custom static analysis security rules
├── config.example.yaml   # Configuration template (copy to gitignored config.yaml)
├── sast_scan.py          # Dedicated SAST scanner CLI entrypoint
├── run_objective.py      # Plain-text objective task router CLI entrypoint
├── red_team.py           # Standalone LLM red-team CLI (SARIF/JSON, offline mode)
├── live_chatbot_api.py   # Test chatbot endpoint server
├── api.py                # Framework REST API server (scan history, WebSocket logs)
├── Dockerfile            # API container image
├── docker-compose.yml    # API + dashboard full-stack setup
├── sample.log            # Sample log file for auditing tests
└── README.md             # Documentation
```

---

## ⚖️ Legal Notice

This tool is strictly intended for authorized security auditing, defensive research, and vulnerability remediation. Users are solely responsible for ensuring compliance with applicable laws, terms of service, and organizational policies. Do not execute security scans or red-teaming routines on systems or codebases without explicit written authorization.
