# Contributing to NIGHTWATCH

Contributions must preserve the no-scan boundary. Do not add target interaction, exploit checks, credential tests, uncontrolled enumeration, or network calls as hidden side effects.

Use harmless reserved-domain fixtures. Add a failing test first, keep authorization server-side, document scoring changes, and run:

```bash
uv sync --group dev
uv run pytest -q
uv run python -m compileall -q nightwatch_api
uv build
```

Connectors require explicit provenance, allowlists, quotas, timeouts, redaction, and audit metadata.
