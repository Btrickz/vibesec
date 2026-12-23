# Development

```sh
pip install -e ".[dev]"
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

GitHub Actions runs lint, format checks, and tests on pushes and pull requests
using Python 3.11 and 3.12.

## Architecture

`cli.py` parses arguments and connects orchestration to reporting. `core/scanner.py`
validates the path, creates the context, and orchestrates project discovery, route
discovery, the three static checks, and optional runtime checks. `discovery/` reads project metadata;
`static/` produces findings; `reporting/` displays results; `utils/filesystem.py`
holds shared filesystem helpers. `findings/` contains models, deduplication,
and report locations. `integrations/` contains the external scanner adapters. No application
code is imported or executed. `runtime/client.py` enforces HTTP scope and bounds;
`runtime/scanner.py` streams observations through the runtime check modules.
