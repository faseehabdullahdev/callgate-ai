<div align="center">
  <img src="docs/assets/logo.svg" width="88" alt="callgate-ai logo" />

  <h1><strong><code>callgate-ai</code></strong></h1>

  <p><em>The Open Source Deterministic TCPA, DNC &amp; PII Compliance Middleware for AI Voice Agents</em></p>

  <p>
    <a href="#60-second-quickstart">Quickstart</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#cli-reference">CLI</a> ·
    <a href="#yaml-policy">Policy</a> ·
    <a href="#security">Security</a>
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-1AEBFF?style=flat-square&labelColor=0B1120" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/Python-3.12%2B-2B7FFF?style=flat-square&labelColor=0B1120" alt="Python 3.12+" />
    <img src="https://img.shields.io/badge/FastAPI-Sidecar-009688?style=flat-square&labelColor=0B1120" alt="FastAPI" />
    <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&labelColor=0B1120" alt="Docker" />
  </p>
  <p>
    <img src="https://img.shields.io/badge/TCPA-Guardrails-1AEBFF?style=flat-square&labelColor=0B1120" alt="TCPA Guardrails" />
    <a href=".github/workflows/ci.yml"><img src="https://github.com/faseehabdullahdev/callgate-ai/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
    <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-Welcome-2B7FFF?style=flat-square&labelColor=0B1120" alt="PRs Welcome" /></a>
  </p>

  <br />

  <img src="docs/assets/hero-preview.svg" width="880" alt="callgate-ai preview" />

  <br />
  <br />

  <h3>Works With</h3>

  <p>
    <img src="https://img.shields.io/badge/LiveKit-0F172A?style=for-the-badge&logo=webrtc&logoColor=1AEBFF" alt="LiveKit" />
    <img src="https://img.shields.io/badge/Vapi-0F172A?style=for-the-badge&logo=phone&logoColor=2B7FFF" alt="Vapi" />
    <img src="https://img.shields.io/badge/Retell_AI-0F172A?style=for-the-badge&logo=wavesurfer&logoColor=1AEBFF" alt="Retell AI" />
    <img src="https://img.shields.io/badge/Twilio-0F172A?style=for-the-badge&logo=twilio&logoColor=F22F46" alt="Twilio" />
    <img src="https://img.shields.io/badge/n8n-0F172A?style=for-the-badge&logo=n8n&logoColor=EA4B71" alt="n8n" />
    <img src="https://img.shields.io/badge/GoHighLevel-0F172A?style=for-the-badge&logo=lightning&logoColor=2B7FFF" alt="GoHighLevel" />
  </p>
</div>

---

## Why `callgate-ai`?

Prompts are probabilistic. Compliance gates cannot be. `callgate-ai` runs as a lightweight, fail-closed FastAPI sidecar, Python SDK, or CLI sitting **between** your AI agent orchestration layer and your telephony/storage providers.

| Capability | System Prompt Compliance | CallGate Deterministic Middleware |
| :--- | :--- | :--- |
| **Execution model** | Probabilistic LLM instruction following | Deterministic Python rules (`phonenumbers`, `zoneinfo`, checksums) |
| **Quiet-hours enforcement** | Guessing local time from area code or UTC | Strict recipient IANA timezone resolution (blocks ambiguous zones) |
| **Do-Not-Call (DNC) checks** | Vulnerable to formatting or extension tricks | E.164 normalization + extension stripping + SHA-256 hashed registry |
| **Frequency capping** | Stateless across calls and retries | Persistent SQLite rolling-window attempt counter |
| **PII redaction** | Best-effort LLM self-censorship | Checksum-verified scrubbing (Luhn, SSA SSN rules, ABA routing) |
| **Failure mode** | Fails open on hallucinations or timeouts | **Fail-closed** by default (`INVALID_NUMBER`, `TIMEZONE_UNRESOLVED`) |
| **Audit trail** | Ephemeral prompt/response logs | Append-only, immutable SQLite audit log with masked phone numbers |

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Voice / SMS Agent<br/>(LiveKit · Vapi · Retell · n8n)"]
    Gate["callgate-ai<br/>FastAPI Sidecar / SDK / CLI"]
    Policy["callgate.yaml<br/>Quiet Hours · Caps · Scrubbers"]
    Rules["Deterministic Rule Engine<br/>E.164 · Timezone · DNC · Cap"]
    Scrubber["Checksum PII Scrubber<br/>SSN · Credit Card · ABA"]
    Store[("SQLite Store<br/>Hashed DNC · Attempts · Audit Log")]
    Carrier["Telephony / SMS Carrier<br/>(Twilio · SIP)"]
    Transcripts["Transcripts / CRM Logs"]

    Agent -->|"POST /v1/check"| Gate
    Agent -->|"POST /v1/scrub"| Gate
    Policy --> Rules
    Policy --> Scrubber
    Gate --> Rules
    Gate --> Scrubber
    Rules <--> Store
    Rules -->|"ALLOWED"| Carrier
    Rules -->|"BLOCKED (fail-closed)"| Agent
    Scrubber -->|"Redacted Text"| Transcripts
```

---

## 60-Second Quickstart

### 1. Launch the sidecar with Docker Compose

```bash
git clone https://github.com/faseehabdullahdev/callgate-ai.git
cd callgate-ai
docker compose up -d --build
```

Verify the server is healthy:

```bash
curl -s http://127.0.0.1:8082/health
```

### 2. Test Allow → Quiet-Hours / DNC Block → PII Scrub

**Allowed call** (New York at `08:30 EST`, inside the `08:00–21:00` window):

```bash
curl -s -X POST http://127.0.0.1:8082/v1/check \
  -H "Content-Type: application/json" \
  -d '{
    "phone_number": "+12125550143",
    "channel": "voice",
    "agent_id": "sales-bot",
    "reference_time_utc": "2026-01-15T13:30:00Z"
  }'
```

**Quiet-hours block** (San Francisco at `05:30 PST`, outside the `08:00–21:00` window):

```bash
curl -s -X POST http://127.0.0.1:8082/v1/check \
  -H "Content-Type: application/json" \
  -d '{
    "phone_number": "+14155552671",
    "channel": "voice",
    "reference_time_utc": "2026-01-15T13:30:00Z"
  }'
```

**DNC registration & block** (hashes the normalized E.164 number with SHA-256 — never stores raw phone numbers):

```bash
curl -s -X POST http://127.0.0.1:8082/v1/dnc/add \
  -H "Content-Type: application/json" \
  -d '{
    "phone_number": "+12125550143",
    "reason": "user_opt_out",
    "source": "ivr"
  }'

curl -s -X POST http://127.0.0.1:8082/v1/check \
  -H "Content-Type: application/json" \
  -d '{
    "phone_number": "+12125550143 ext. 42",
    "channel": "voice",
    "reference_time_utc": "2026-01-15T13:30:00Z"
  }'
```

**Deterministic PII scrub** (redacts checksum-verified SSNs, credit cards, and ABA routing numbers before saving transcripts or sending text to downstream tools):

```bash
curl -s -X POST http://127.0.0.1:8082/v1/scrub \
  -H "Content-Type: application/json" \
  -d '{
    "text": "My SSN is 123-45-6789, card 4111-1111-1111-1111, routing 021000021."
  }'
```

> Local Python installation is also available: `pip install -e ".[dev]"` and `callgate serve --config callgate.yaml`.

---

## CLI Reference

| Command | Description | Common Options |
| :--- | :--- | :--- |
| `callgate validate` | Load and validate a `callgate.yaml` policy file and print a summary table. | `--config`, `-c` |
| `callgate check <PHONE>` | Evaluate TCPA quiet hours, DNC registry, and frequency caps for a phone number. | `--channel`, `--config`, `--db`, `--at`, `--agent-id`, `--no-record`, `--json`, `--fail-on-block` |
| `callgate dnc-add <PHONE>` | Normalize, SHA-256 hash, mask, and register a phone number on the DNC list. | `--config`, `--db`, `--reason`, `--source` |
| `callgate scrub <TEXT>` | Deterministically redact SSNs, credit cards, and ABA routing numbers from text. | `--config`, `-c`, `--json` |
| `callgate audit` | Display recent immutable, append-only compliance audit log entries. | `--db`, `--config`, `--limit`, `--json` |
| `callgate serve` | Start the FastAPI HTTP compliance sidecar server (honors `CALLGATE_DB` and `CALLGATE_CONFIG`). | `--config`, `--db`, `--host`, `--port` |

---

## YAML Policy

Default policy shipped in [`callgate.yaml`](callgate.yaml):

```yaml
# CallGate AI - Default Deterministic Compliance Policy
version: "1.0"
database_path: "callgate.db"
fail_closed: true

quiet_hours:
  enabled: true
  start_time: "08:00"
  end_time: "21:00"
  default_region: "US"
  fallback_timezone: null

frequency_cap:
  enabled: true
  max_attempts: 3
  window_hours: 24

scrubbers:
  ssn: true
  credit_card: true
  routing_number: true
```

- `quiet_hours.start_time` → `end_time` defines the **allowed** local contact window (outside it is blocked as `QUIET_HOURS`).
- Setting `fallback_timezone: null` with `fail_closed: true` blocks calls whose local timezone cannot be unambiguously resolved (`TIMEZONE_UNRESOLVED`).
- Container deployments override storage location via `CALLGATE_DB=/data/callgate.db` mounted on the persistent `callgate_data` volume.

---

## Suite Links

Built as part of the open-source AI engineering suite by **Faseeh Abdullah**:

- **GitHub Profile & Repositories:** [github.com/faseehabdullahdev](https://github.com/faseehabdullahdev)
- **Integration Examples:** [`examples/livekit_example.py`](examples/livekit_example.py) · [`examples/vapi_webhook_example.py`](examples/vapi_webhook_example.py)
- **Interactive Demo:** [`demo/mock_voice_agent.py`](demo/mock_voice_agent.py)

---

## Legal Disclaimer

> **Not Legal Advice.** `callgate-ai` is open-source technical guardrail middleware designed to assist engineering teams with deterministic calling-window checks, DNC registry lookups, frequency caps, and PII redaction. It does **not** constitute legal advice, does **not** guarantee compliance with the TCPA, TSR, FCC rulings, state-level mini-TCPA statutes, PCI-DSS, or HIPAA, and does **not** replace formal consent tracking or review by qualified legal counsel. Always consult your legal and compliance teams before deploying automated outbound calling or messaging systems.

---

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, Ruff formatting/linting checks, pytest requirements, and PII safety guidelines before opening a pull request.

## Security

- **Privacy-by-design storage:** Raw phone numbers are never written to the DNC registry or immutable audit log—only SHA-256 hashes and masked values (`+1415***2671`).
- **Append-only audit trail:** SQLite triggers prevent `UPDATE` and `DELETE` on `compliance_audit_log`.
- **Non-root container runtime:** The Docker image runs as unprivileged user `callgate` (UID `10001`).
- To report a vulnerability or compliance bypass privately, please use GitHub Security Advisories or reach out via [github.com/faseehabdullahdev](https://github.com/faseehabdullahdev).

## License

Released under the [MIT License](LICENSE) © 2026 Faseeh Abdullah.
