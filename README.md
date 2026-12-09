# envdiff
[![PyPI version](https://img.shields.io/pypi/v/envdiff-guard.svg)](https://pypi.org/project/envdiff-guard/)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://pypi.org/project/envdiff-guard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Zero-dependency Python 3 CLI to validate, diff, and scan dotenv configuration files for leaked secrets.**

No external packages. No network calls. No telemetry. Pure Python standard library (`>= 3.9`), MIT-licensed.

---

## The Problem

Environment configuration files silently break deployments and leak credentials:

- A teammate adds a new variable to the template file, and staging/CI forgets it until runtime.
- A stray space (`KEY = value`), unclosed quote, or duplicate key subtly breaks shell sourcing or overrides a value.
- A live API key (AWS, Stripe, GitHub, OpenAI, Anthropic, database password) accidentally ends up committed to git.

`envdiff` catches all three in milliseconds, locally or in CI, with zero dependencies to install.

---

## Features

1. **Syntax & Style Linting (`envdiff check`)**: Detects missing `=`, invalid key names, unclosed quotes, trailing garbage, duplicate keys, spaces around `=`, lowercase keys, empty values, and unquoted whitespace.
2. **Safe Config Diffing (`envdiff diff`)**: Compares a base/template file against a target environment file and highlights **missing**, **added**, and **changed** keys. Values are **redacted by default** so secrets never leak into CI logs (`--show-values` to opt in; `--keys-only` to check key parity only).
3. **Secret Leak Detection (`envdiff scan`)**: Detects AWS Access Keys, GitHub tokens, Stripe live/test keys, OpenAI & Anthropic API keys, Slack tokens, Google API keys, PEM private keys, JWTs, database URLs with hardcoded passwords, and high-entropy values on sensitive key names — while ignoring template placeholders (`<YOUR_KEY>`, `changeme`, `${VAR}`).
4. **All-in-One Audit (`envdiff audit`)**: Runs lint + secret scan (+ optional `--compare` diff) in a single command.
5. **CI/CD Friendly**: `--strict` exits with code `1` on any warning, diff, or finding; `--json` outputs machine-readable JSON.

---

## Installation

### From PyPI (recommended)

```bash
pip install envdiff-guard
```

Once installed, run the CLI directly with `envdiff`:

```bash
envdiff --version
```

### Python 3.9+ standard library only (zero external dependencies):

```bash
# Run directly (zero install)
python3 -m envdiff --help

# Optional offline local install (exposes `envdiff` command)
pip install --no-build-isolation --no-deps .
```

## Usage Examples

```bash
# 1. Validate syntax & style (--strict fails on warnings)
python3 -m envdiff check examples/example.dotenv examples/local.dotenv --strict

# 2. Diff two files (values redacted by default; --keys-only checks key parity)
python3 -m envdiff diff examples/example.dotenv examples/local.dotenv --strict

# 3. Scan for likely committed API keys / secrets
python3 -m envdiff scan examples/local.dotenv --strict

# 4. All-in-one CI audit with JSON output
python3 -m envdiff audit examples/local.dotenv --compare examples/example.dotenv --strict --json
```

## Exit Codes

- `0`: Clean / OK (or informational `diff` without `--strict`)
- `1`: Syntax error, high-severity secret, or `--strict` failure (warnings, medium findings, diffs)
- `2`: Invalid CLI usage or unreadable/missing file

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Support / Buy

`envdiff` is 100% free, open-source (MIT), and fully featured — no gated features, no telemetry, no obligation.

If it saves you time or prevents a leaked key, voluntary support is welcome:

- **Support / Buy:** https://buy.polar.sh/polar_cl_TA69Zh3BFGZY1F5MiC5NeSZ690SgC515qennY4AFC7J

## License

MIT License — see [LICENSE](LICENSE).
