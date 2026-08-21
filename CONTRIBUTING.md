# Contributing

Contributions must preserve deterministic, offline contract behavior. New public fields require an explicit compatibility decision, JSON Schema update, canonical-hash assessment, sealed fixture, negative test, and documentation update. Do not add cloud SDKs, credential providers, database clients, network calls, telemetry exporters, or framework text to Core.

Before opening a pull request, run `python scripts/build_fixtures.py`, `python scripts/export_schemas.py`, `ruff check .`, `ruff format --check .`, `mypy src`, and `pytest`. Keep generated schemas and sealed fixtures in sync with public model changes.
