# Contributing to `callgate-ai`

Thank you for helping make AI voice and SMS systems safer and deterministically compliant.

## Development Setup

1. **Fork and clone** the repository:

   ```bash
   git clone https://github.com/<your-username>/callgate-ai.git
   cd callgate-ai
   ```

2. **Create a Python 3.12+ virtual environment** and install editable dependencies:

   ```bash
   python -m venv .venv
   # Linux / macOS
   source .venv/bin/activate
   # Windows PowerShell
   .\.venv\Scripts\Activate.ps1

   pip install -e ".[dev]"
   ```

## Local Verification Checks

Before opening a pull request, make sure formatting, linting, and tests all pass cleanly:

```bash
ruff check .
ruff format --check .
pytest -v
```

If you modify `Dockerfile` or `docker-compose.yml`, also validate the Compose configuration:

```bash
docker compose config -q
```

## Security & PII Guidelines

- **Never commit real PII** (phone numbers, SSNs, credit card numbers, ABA routing numbers, transcripts, or `.env` files). Use synthetic, RFC/documentation, or test-only values (e.g., `+14155552671`, `+12125550143`, Luhn test cards).
- **Never persist raw phone numbers** in DNC registries, audit logs, error messages, or tests. Always use SHA-256 hashes (`hash_phone`) and masked representations (`mask_phone`).
- **Fail closed by default.** Any new compliance rule or parser edge case must block rather than silently allow when input is malformed or a timezone cannot be resolved.
- **Avoid echoing sensitive inputs** in exception messages, CLI panels, or HTTP error details.
- **Keep tests isolated.** Use pytest's `tmp_path` fixture for SQLite databases and never leave temporary `.db` files in the repository root.

## Pull Request Checklist

- [ ] Changes target a single, focused concern with clear Python 3.12+ type annotations.
- [ ] New behavior and edge cases are covered by unit or integration tests in `tests/`.
- [ ] `ruff check .` passes with zero warnings (line length `100`, rules `E`, `F`, `I`, `UP`, `B`).
- [ ] `ruff format --check .` passes cleanly.
- [ ] `pytest -v` passes completely without leaving temporary `.db` files behind.
- [ ] Documentation (`README.md`, docstrings, `callgate.yaml`) is updated when behavior or CLI/API options change.
- [ ] No real PII, secrets, or legal-advice claims are introduced.

## Reporting Security Issues

If you discover a vulnerability or compliance bypass, please avoid filing a public issue with exploit details. Report it privately through GitHub Security Advisories or contact the maintainer directly via [github.com/faseehabdullahdev](https://github.com/faseehabdullahdev).
