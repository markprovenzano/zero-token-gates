# zero-token-gates

[![CI](https://github.com/markprovenzano/zero-token-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/markprovenzano/zero-token-gates/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

🎧 **Prefer to listen?** Hear the 4-minute breakdown on the [mprovenAI Listening Room](https://markprovenzano.github.io/markprovenzano/#audio-zero-token-gates).

Offline merge gates for a Python repository. The CLI walks the tree, runs deterministic AST and text checks, and exits without calling a model or installing a runtime dependency.

This package is the standalone spin-off of the code-check rules in [markprovenzano/mprovenAI](https://github.com/markprovenzano/mprovenAI). Pair it with [markprovenzano/paired-canary-bench](https://github.com/markprovenzano/paired-canary-bench) when you also want poisoned-versus-clean review canaries.

## Five-second demo

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m zero_token_gates --demo
```

The demo stays offline. It writes a poisoned fixture and a clean fixture into a temporary directory, runs every bundled gate, and prints whether the poisoned tree was caught and the clean tree stayed quiet.

`--format json` prints the same showcase as JSON. `--format markdown` prints a Markdown table. `--markdown-out report.md` writes that redacted Markdown file.

## Scan a repository

```powershell
python -m zero_token_gates --path . --strict
```

`--strict` exits 1 when any error-severity finding is present and 0 when the tree is clean. `--gates complexity_and_security,secrets_and_pii` runs a subset. `--only` is an alias for `--gates`. `python -m zero_token_gates check --path . --strict` is accepted as the same scan. `--list-gates` prints every gate ID, category, and description.

Optional `zero-token-gates.json` at the scan root can raise or lower `max_file_lines` and `max_complexity`, declare extra import roots, forbid import prefixes, set layer rules, and point at a ratchet baseline. `--max-lines` and `--max-complexity` override the same caps from the CLI. `--config path\to\zero-token-gates.json` loads a config from an explicit path.

## Bundled gates

| Gate ID | Category | What it checks |
| --- | --- | --- |
| `preflight` | hygiene | UTF-8 decoding, Python parse validity, merge conflict markers |
| `complexity_and_security` | quality | Module line cap (default 350), McCabe cap (default 10), `eval` / `exec` / `shell=True` / unsafe pickle / `yaml.load` without SafeLoader |
| `secrets_and_pii` | security | Bearer tokens, `sk-*` keys, `org_*` IDs, private key headers, hardcoded password assignments, personal local paths, PII |
| `anti_hardcoding` | hygiene | Hardcoded model-name lists, magic timeout/retry/budget constants, personal or machine paths in Python source |
| `policy_cap_gate` | policy | **Static-Knob Ratchet Gate**: newly introduced static numeric or policy caps in Python or JSON |
| `boundaries_and_deps` | boundaries | Stdlib-only or declared-dependency imports, plus optional forbidden cross-layer imports |
| `sandbox_boundary` | sandbox | Path traversal markers, unguarded subprocess string commands, writes outside allowed roots |
| `distinct_model_family` | policy | Drafter/Checker pairs stay on distinct canonical providers and model families unless `allow_same_family` is set |
| `package_sprawl_and_doc_budget` | quality | Caps modules per package (default 15) and Markdown paragraph length (default 1800) |
| `cap_ratchet_integrity` | policy | Keeps `max_file_lines`, `max_modules_per_package`, and grandfathered cap maps from loosening |

### Distinct model-family gate

`distinct_model_family` normalizes model IDs with `canonical_model_family()`, stripping namespaces, parameter-size tokens such as `120b` and `30b-a3b`, version numbers, and tier suffixes declared in optional `model_family_policy`. It scans JSON pair payloads and configured `pair_payload_paths`. A job fails closed when Drafter and Checker share a canonical provider or family. Set `allow_same_family` to `true` in the payload or config, or pass `--allow-same-family`, to opt in.

```json
{
  "drafter_provider": "synth_prov_a",
  "drafter_model": "synth-org/synth-family-120b",
  "checker_provider": "synth_prov_b",
  "checker_model": "synth-other-20b"
}
```

```powershell
python -m zero_token_gates --path . --only distinct_model_family --strict
```

### Package-sprawl and doc-budget gate

`package_sprawl_and_doc_budget` stays quiet until config opts in or the gate is selected explicitly. Then it caps Python modules per package directory at `max_modules_per_package` (default 15). Optional `grandfathered_package_module_caps` may keep a higher ceiling for a legacy directory; those values stay non-increasing against the committed ratchet. Markdown files listed in `doc_budget_targets` keep each paragraph at or below `max_doc_paragraph_chars` (default 1800). Fenced code blocks and tables are ignored.

```json
{
  "package_roots": ["src"],
  "max_modules_per_package": 15,
  "grandfathered_package_module_caps": {"src/legacy_parts": 18},
  "doc_budget_targets": ["docs/architecture.md", "HANDOFF.md"],
  "max_doc_paragraph_chars": 1800
}
```

### Cap-ratchet integrity gate

`cap_ratchet_integrity` compares `zero-token-gates.json` thresholds against a committed ratchet baseline or `cap_ratchet.ceilings`. Raising `max_file_lines`, `max_complexity`, `max_modules_per_package`, `max_doc_paragraph_chars`, `grandfathered_line_caps`, or `grandfathered_package_module_caps` fails the gate. `--init-ratchet` now also snapshots the current caps.

```json
{
  "cap_ratchet": {
    "ceilings": {
      "max_file_lines": 350,
      "max_modules_per_package": 15
    }
  }
}
```

### Static-Knob Ratchet Gate

`policy_cap_gate` treats a new static cap as a merge blocker. In Python it flags module-level `UPPER_CASE` names that end in suffixes such as `_CAP`, `_LIMIT`, or `_TIMEOUT_SECONDS` when the value is a numeric or static policy literal. A nearby `# safety-invariant: <reason>` comment keeps a documented hard stop. In JSON it flags keys whose names end in suffixes such as `_seconds`, `_cap`, or `_limit` and whose values are numbers.

Drop a `zero-token-gates.ratchet.json` baseline next to the scan root to freeze the knobs you already have:

```json
{
  "python_names": ["LEGACY_TOKEN_LIMIT"],
  "json_keys": {
    "config/app.json": ["timeout_seconds"]
  }
}
```

After that freeze, a new static knob fails the gate. Existing names listed in the baseline stay allowed.

For a legacy tree, freeze the knobs that are already there in about ten seconds:

```powershell
python -m zero_token_gates --path . --init-ratchet
python -m zero_token_gates --path . --gates policy_cap_gate --strict
```

`--init-ratchet` walks `--path`, records currently present Python static policy cap names and JSON static knob keys, and writes a sorted baseline. It stores names only, never secret values. The default output is `<path>/zero-token-gates.ratchet.json`. Pass `--ratchet-out FILE` to write somewhere else. If that file already exists, the command exits 2 unless you also pass `--force`.

## CLI reference

```
python -m zero_token_gates [check] [--path DIR] [--gates LIST|all] [--only LIST]
                           [--demo] [--format text|json|markdown] [--markdown-out FILE]
                           [--strict] [--list-gates] [--config FILE]
                           [--max-lines N] [--max-complexity N] [--allow-same-family]
                           [--init-ratchet] [--ratchet-out FILE] [--force]
```

| Flag | Meaning |
| --- | --- |
| `--path` | Repository root to scan. Default `.` |
| `--gates` / `--only` | Comma-separated gate IDs, or `all` |
| `--demo` | Offline poisoned vs clean fixture showcase |
| `--format` | `text`, `json`, or `markdown` |
| `--markdown-out` | Write the Markdown report to a file |
| `--strict` | Exit 1 on any error-severity finding |
| `--list-gates` | Print gate IDs, categories, and descriptions |
| `--config` | Optional JSON config path |
| `--max-lines` | Override the module line cap |
| `--max-complexity` | Override the McCabe cap |
| `--allow-same-family` | Allow Drafter/Checker pairs that share a provider or model family |
| `--init-ratchet` | Write a sorted ratchet baseline of current Python cap names, JSON knob keys, and verification caps |
| `--ratchet-out` | Output path for `--init-ratchet`. Default `<path>/zero-token-gates.ratchet.json` |
| `--force` | Overwrite an existing ratchet baseline when used with `--init-ratchet` |

Matched secret values are redacted in terminal, JSON, and Markdown output.

## Use in GitHub Actions

```yaml
name: zero-token-gates
on:
  pull_request:
  push:
    branches: [main]

jobs:
  gates:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: markprovenzano/zero-token-gates@v0.2.0
        with:
          path: .
          strict: "true"
```

The composite action sets up Python, puts the action `src` tree on `PYTHONPATH`, and runs `python -m zero_token_gates`. It does not pip-install the package at runtime.

## Development

```powershell
pip install -e ".[dev]"
ruff check src tests
mypy src
coverage run --branch -m unittest discover -s tests -v
coverage report -m --fail-under=85
python -m zero_token_gates --demo
python -m zero_token_gates --path . --strict
```

Runtime dependencies are the Python 3.11+ standard library. `ruff`, `mypy`, `coverage`, and `pytest` live in the `dev` extra.

## License

Apache-2.0. See `LICENSE`.
