# Design and research roadmap

## Architecture

1. Registry: small algorithm taxonomy, purpose-specific recommendations and explicit family retirement semantics.
2. Discovery: bounded text-pattern candidates. Output is independent of OpenSSL and distinguishes coverage gaps from a clean candidate set.
3. Triage: group candidates by algorithm and map them to migration review tasks. Owners must supply sensitivity, criticality and protocol context; no unsupported numerical risk score.
4. Adapter runtime: trusted OpenSSL binary, argument arrays (no shell), timeouts and temporary local keys. Baseline must succeed before policy denial is interpreted as a retirement blocker.
5. TLS: a single explicit authorized endpoint, authenticated handshake, one offered group; unsuccessful results are inconclusive.
6. Evidence: JSON, optional CycloneDX-shaped algorithm inventory, and CI exit codes.

## Threat model

Use on trusted, stable source checkouts and isolated test environments. Trust the interpreter, local OpenSSL executable and provider configuration. The scanner is not designed for adversarial concurrent filesystem mutation. Manifests are declarative, not executable, and contain no external paths or secrets. Local output may expose source paths; do not upload reports without review. Temporary files are deleted on normal exit but this is not guaranteed secure erasure. A forced process termination could leave temporary material. All generated keys are disposable synthetic test keys.

## Evidence semantics

`candidate`: a text-pattern occurrence, not confirmed runtime use.
`openssl-executed`: a synthetic cryptographic primitive completed successfully.
`local-harness-policy`: the selected algorithm was denied before the local adapter was invoked. This is controlled policy simulation, not a cryptanalytic attack or global enforcement.
`inconclusive`: baseline/provider/TLS failure or missing coverage. Never convert it to a pass.

## Next releases (not implemented)

- Structured language-aware discovery, certificate and SSH inventory, dependency tracing and schema validation of CBOM outputs.
- User-controlled staging application adapters, workflow dependency graphs, actual service-level retirement and fallback/rollback tests; no arbitrary execution from untrusted manifests.
- Model registry, artifact verification, JWT and service identity end-to-end integrations. Explicitly separate key agreement and authentication.
- Baseline/differential CI policy with reviewable exceptions and signed evidence provenance.
- Reproducible public benchmark with representative applications, independently labeled inventory ground truth, precision/recall, overhead, recovery time and failure attribution; compare existing tools rather than claim novelty prematurely.
- Cross-platform CI evidence, package signing, dependency pinning, independent security review, and a public contribution process.

## Research hypothesis

A retirement drill that tests application-level behavior under explicit algorithm-denial policies may identify migration failures that inventory-only scanning misses. Evaluate this hypothesis on public, representative applications against a discovery-only baseline. The initial primitive-level fixtures establish feasibility but do not test this hypothesis or demonstrate novelty.
