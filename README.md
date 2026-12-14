# Python Rekor Monitor Template
[![CodeQL](https://github.com/willjliu02/sigstore-artifact/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/willjliu02/sigstore-artifact/actions/workflows/github-code-scanning/codeql)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/willjliu02/sigstore-artifact/badge)](https://scorecard.dev/viewer/?uri=github.com/willjliu02/sigstore-artifact)
[![build](https://github.com/willjliu02/sigstore-artifact/actions/workflows/ci.yml/badge.svg)](https://github.com/willjliu02/sigstore-artifact/actions/workflows/ci.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18120/baseline)](https://www.bestpractices.dev/projects/18120)

Verify artifact signatures and Rekor transparency log inclusion and consistency
proofs. This project is coursework for NYU CS-GY 9223 Software Supply Chain Security.

# Verifying the SBOM
```bash
# Build the package:
poetry build

#Install cosign
Look at the resources at https://www.sigstore.dev/

#Verify the Attestation:
cosign verify-blob-attestation \
  --bundle bom-bundle.json \
  --type https://cyclonedx.org/bom \
  --certificate-identity wjl9629@nyu.edu \
  --certificate-oidc-issuer https://accounts.google.com \
  dist/rekor_monitor_wjl9629-0.1.0-py3-none-any.whl

#Look for a valid verification:
Verified OK
```

## Installation

Install Python 3.14 or later and Poetry, then run from the repository root:

```bash
poetry install --with dev
```

## Usage

```bash
# Show all options.
poetry run python -m rekor_monitor_wjl9629.main --help

# Fetch the latest Rekor checkpoint.
poetry run python -m rekor_monitor_wjl9629.main -c

# Verify an artifact using its Rekor log index.
poetry run python -m rekor_monitor_wjl9629.main --inclusion LOG_INDEX --artifact PATH_TO_ARTIFACT

# Check consistency against a previous checkpoint.
poetry run python -m rekor_monitor_wjl9629.main --consistency --tree-id TREE_ID --tree-size TREE_SIZE --root-hash ROOT_HASH
```

Replace the uppercase placeholders with your values. Add `--debug` for diagnostic
output. Rekor queries require an internet connection.

## Development

Install TruffleHog locally, then enable the pre-commit secret scan:

```bash
poetry run pre-commit install
```

Run formatting, static analysis, and the offline tests before submitting changes:

```bash
poetry run ruff format .
poetry run ruff check .
poetry run mypy src/rekor_monitor_wjl9629
poetry run bandit -r src tests scripts
poetry run pytest --cov=rekor_monitor_wjl9629 --cov-report=term-missing --cov-fail-under=75
```

Tests mock Rekor HTTP responses and must maintain at least 75% coverage.
See CONTRIBUTING.md for contribution guidelines and SECURITY.md for reporting
vulnerabilities.
