# PQDrill

[![PyPI](https://img.shields.io/pypi/v/pqdrill)](https://pypi.org/project/pqdrill/) [![Tests](https://github.com/sunilteja93/pqdrill/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sunilteja93/pqdrill/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

**Practice cryptographic algorithm retirement before you need it.**

PQDrill is an experimental, local-first toolkit for cryptographic inventory, migration triage and controlled algorithm retirement drills. It exercises established OpenSSL implementations rather than inventing cryptography. It is designed for developers, security engineers and infrastructure teams evaluating post-quantum migration.

> Alpha software. Not a cryptographic library, production protection, compliance certification, complete inventory or proof that any algorithm has been broken. The drill policy is scoped to synthetic test adapters and explicitly instrumented application calls, not a global OpenSSL or application policy.

## Quick start

Python 3.10+ is required; the inventory, migration plan and policy commands have no runtime Python dependencies. Runtime PQC tests and hybrid TLS need OpenSSL 3.5+ with compatible provider support. Use a trusted OpenSSL executable. On macOS, install OpenSSL 3 via Homebrew if needed and use its executable explicitly (Apple's system `openssl` may be LibreSSL).

Install from [PyPI](https://pypi.org/project/pqdrill/):

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pqdrill
pqdrill --version
pqdrill capabilities
# macOS with Homebrew OpenSSL:
pqdrill --openssl "$(brew --prefix openssl@3)/bin/openssl" capabilities
```

Try a synthetic algorithm retirement drill from any directory with compatible OpenSSL:

```sh
pqdrill drill --profile ai-infrastructure --retire RSA
```

Exit code 1 is expected when the synthetic RSA workflow is blocked; exit 2 indicates incomplete evidence or execution error. Surviving a drill is not proof of post-quantum readiness.

The first public package is [v0.3.1](https://pypi.org/project/pqdrill/0.3.1/), published via GitHub Actions Trusted Publishing with digital publication attestations. To reproduce the repository examples below, clone the matching release tag (the wheel does not include the example tree), then install from source in a clean environment:

```sh
git clone --branch v0.3.1 https://github.com/sunilteja93/pqdrill.git
cd pqdrill
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```


## Inventory and migration triage

```sh
pqdrill scan examples/ai-infrastructure
pqdrill scan examples/ai-infrastructure --format cbom > inventory.cdx.json
pqdrill plan examples/ai-infrastructure
pqdrill verify examples/ai-infrastructure --profile pqc
```

The scanner reports algorithm candidates, paths, line numbers, purpose, risk category and replacement guidance. It never emits matched source lines. It skips hidden files/directories, vendor directories, private key PEM content and binary/oversize files. It is deliberately bounded. It does not resolve dependencies, parse certificates or binaries, understand runtime reachability, or identify every use. Comments, test code and configuration strings can be false positives. Review all findings and protect reports: filenames may be sensitive. The optional CycloneDX 1.6-shaped CBOM lists heuristic algorithm components and candidate locations; it is not a complete cryptographic bill of materials.

## Retirement drills

```sh
pqdrill drill --profile ai-infrastructure --retire RSA
pqdrill drill --profile ai-infrastructure --retire ECC
pqdrill drill --profile ai-infrastructure --retire ML-KEM --retire ML-DSA
pqdrill drill --manifest examples/ai-infrastructure/workflows.json --retire RSA
```

Each declared workflow first runs a baseline using disposable keys and synthetic messages. The harness then denies the selected family before invoking the affected adapter and reruns permitted operations. Signature workflows verify a valid signature and reject an altered message; KEM workflows check matching encapsulated and decapsulated shared secrets. Reports distinguish baseline failure, policy denial, survived fixture and inconclusive results. No user secrets or artifacts are processed. No shell commands from a manifest are executed.

The sample AI profile models isolated signing/key-establishment operations relevant to AI infrastructure. It does not run a real model registry, JWT service or distributed training system. Ed25519 survives an RSA-only retirement but remains quantum-vulnerable. Surviving a drill is not equivalent to PQ readiness. See [design and limitations](docs/design.md).

Custom manifests declare 1–32 synthetic operation adapters with unique IDs, an operation (`signature` or `kem`) and supported algorithm. Supported signature algorithms: RSA (2048-bit fixture), ECDSA (P-256 fixture), Ed25519, ML-DSA-44/65/87 and SLH-DSA-SHA2-128s. KEM: ML-KEM-512/768/1024. These are test selections, not production algorithm recommendations.

## TLS key-establishment check

```sh
# Replace with a server you own or are explicitly authorized to test.
pqdrill tls localhost --port 443 --ca-file /path/to/trusted-ca.pem
```

The probe offers a single TLS 1.3 group (default `X25519MLKEM768`), validates the certificate chain and hostname/IP, and reports a verified connection or an inconclusive result. `--group X25519` tests classical compatibility. No endpoint discovery, retries or bulk scanning. A hybrid handshake does not prove PQ certificate authentication. The integration tests provide a reproducible local server with a disposable certificate.

## Automation

Commands emit JSON to stdout except the HTML report command. Diagnostics are sent to stderr. Exit codes: **0** command completed (for verify, no candidates found; for drill, no blocked or inconclusive fixtures); **1** review-required candidates or policy-blocked fixtures; **2** incomplete scan, inconclusive result or execution error. A zero is not a compliance guarantee. An RSA retirement drill intentionally returns 1 when it finds the synthetic legacy workflow.

```sh
python -m pip install -e '.[test]'
python -m pytest -q
PQDRILL_REQUIRE_PQC=1 python -m pytest -q
```

The second test command requires compatible PQC support rather than skipping those integration tests. The repository includes a GitHub Actions workflow and a Dockerfile. To build the image (requires Docker):

```sh
docker build -t pqdrill:local .
docker run --rm pqdrill:local capabilities
docker run --rm --network none pqdrill:local drill --profile ai-infrastructure --retire RSA
```

Hosted CI has passed on Linux and macOS with Python 3.10 and 3.13, including a dedicated post-quantum cryptography test environment. The Docker configuration has not yet been independently validated. Container base tags and dependencies should be pinned by digest/hash for controlled deployments.

## Standards and references

- [NIST PQC program](https://www.nist.gov/pqc), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
- [NCCoE migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc).
- [OpenSSL 3.5 TLS groups](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/).
- [CycloneDX specification](https://github.com/CycloneDX/specification).

NIST standardization does not mean every implementation is FIPS-validated. ML-KEM is a KEM, not a general-purpose encryption or signature algorithm. No claim of NIST endorsement is made.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [roadmap](docs/design.md). Contributions should include test fixtures, explicit evidence categories and documented limitations. Never submit private keys, real customer data or proprietary code. Apache-2.0 licensed.

## Opt-in application drills (0.2.0)

In a trusted test checkout, use `from pqdrill.application import guarded_call` and wrap each relevant cryptographic operation: `guarded_call("workflow-id", "RSA", existing_callable, *args, **kwargs)`. The label must accurately describe the operation. The wrapper records completion, failure or policy denial, without recording arguments. It raises `AlgorithmRetired` before running denied operations. It does not intercept uninstrumented crypto or verify that a callable uses its declared algorithm. Run only trusted commands in disposable staging, with no production credentials; the command runs twice, without a shell, and must clean up its children before returning. A missing event stream, failed baseline, or unmatched observed coverage is inconclusive. A nonzero retirement exit with denials is not proof of exclusive causation.

```sh
pqdrill init
pqdrill drill --retire RSA --run "python -m pytest -q examples/application/test_artifact.py"
pqdrill report --format html > pqdrill-report.html
```

The sample actually signs and verifies a disposable model artifact with OpenSSL, and rejects altered content. It requires OpenSSL 3.5+ for ML-DSA. `--openssl` selects the fixture backend, not the executable used by your application. Configure your application's PATH separately. `--run` executes an explicit trusted command; it never reads commands from a manifest. Exit 1 indicates observed denial; exit 2 indicates incomplete evidence. The latest drill is saved in `.pqdrill/last-report.json`; reports may contain workflow names and should be kept private. The inventory scanner skips recognized generated PQDrill JSON reports and counts them separately. Test code and source references still remain heuristic candidates. No compliance or production-security claim is made.

## Operation timing and evidence dashboard (v0.3.0)

```sh
pqdrill benchmark --iterations 5 > benchmark.json
pqdrill report --input benchmark.json --format html > benchmark.html
pqdrill scan examples > inventory.json
pqdrill report --input inventory.json --format html > inventory.html
```

The benchmark generates disposable keys, performs verified signing or KEM operations, and records wall-clock subprocess latency by phase (key generation, public-key export, signing/verification or encapsulation/decapsulation). Median and nearest-rank P95 are descriptive, not primitive-only performance: they include process startup and file I/O. The default exercises five algorithms; repeat `--algorithm` to select specific ones. Any failed trial makes the benchmark inconclusive (exit 2). No memory or production throughput measurements are provided.

HTML dashboards summarize outcomes, incomplete evidence, benchmark timing and file-to-algorithm reference counts with full raw JSON and limitations retained. Inventory findings include heuristic context labels (test-file, comment-only-line, configuration, example-file, source-reference). They are not AST-resolved API calls and do not exclude tests or comments from the policy gate. A file-to-algorithm reference map is not a runtime service dependency graph. Partial retirement denials are inconclusive when the denial count does not match the baseline count.
