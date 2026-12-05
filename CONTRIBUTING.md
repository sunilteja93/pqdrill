# Contributing

Use a local virtual environment, install `.[test]`, and run `python -m pytest -q`. For changes to runtime adapters, also run with `PQDRILL_REQUIRE_PQC=1` against a compatible OpenSSL 3.5+ provider. Keep evidence honest, include positive and negative tests, and avoid implementing cryptographic primitives from scratch. Only contribute material you have the right to license under Apache-2.0. Do not include production keys, logs or proprietary code.
