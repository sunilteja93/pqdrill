"""Baseline versus retirement for explicit, synthetic workflow adapters."""
import json
from pathlib import Path
from .backend import OpenSSL, SIGN, KEM, BackendError, Retired
from .registry import canonical, retirement

DEMO = [
    {"id": "legacy-model-signing", "operation": "signature", "algorithm": "RSA"},
    {"id": "migrated-model-signing", "operation": "signature", "algorithm": "ML-DSA-65"},
    {"id": "alternative-signing", "operation": "signature", "algorithm": "SLH-DSA-SHA2-128s"},
    {"id": "session-key-establishment", "operation": "kem", "algorithm": "ML-KEM-768"},
    {"id": "legacy-agent-signing", "operation": "signature", "algorithm": "Ed25519"},
]

def load_manifest(path: Path) -> list[dict]:
    with path.open("rb") as f:
        raw = f.read(256_001)
    if len(raw) > 256_000:
        raise ValueError("manifest too large")
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {"schema_version", "workflows"} or data["schema_version"] != 1:
        raise ValueError("expected manifest schema version 1")
    items = data["workflows"]
    if not isinstance(items, list) or not 1 <= len(items) <= 32:
        raise ValueError("manifest must contain 1–32 workflows")
    ids = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != {"id", "operation", "algorithm"} or not all(isinstance(v, str) for v in item.values()):
            raise ValueError("invalid workflow fields")
        if not item["id"] or len(item["id"]) > 100 or item["id"] in ids or not all(c.isascii() and (c.isalnum() or c in "-_.") for c in item["id"]):
            raise ValueError("invalid or duplicate workflow id")
        ids.add(item["id"])
        item["algorithm"] = canonical(item["algorithm"])
        if not ((item["operation"] == "signature" and item["algorithm"] in SIGN) or (item["operation"] == "kem" and item["algorithm"] in KEM)):
            raise ValueError("unsupported workflow adapter")
    return items

def run_drill(backend: OpenSSL, workflows: list[dict], retire: list[str]) -> dict:
    targets = {retirement(r) for r in retire}
    if not targets:
        raise ValueError("at least one retirement target required")
    def execute(item, denied):
        try:
            return {"status": "passed", **backend.exercise(item["operation"], item["algorithm"], denied)}
        except Retired:
            return {"status": "policy-denied", "evidence": "local-harness-policy"}
        except BackendError as e:
            return {"status": "inconclusive", "reason": str(e)}
    rows = []
    for item in workflows:
        baseline = execute(item, set())
        retired = execute(item, targets) if baseline["status"] == "passed" else {"status": "not-run"}
        outcome = "blocked" if retired["status"] == "policy-denied" else ("survived" if retired["status"] == "passed" else "inconclusive")
        rows.append({**item, "baseline": baseline, "retirement": retired, "outcome": outcome})
    counts = {k: sum(row["outcome"] == k for row in rows) for k in ("blocked", "survived", "inconclusive")}
    return {"schema_version": 1, "kind": "retirement-drill", "retired": sorted(targets), "workflows": rows, "counts": counts, "limitations": ["Synthetic fixtures and adapter-scoped policy; no global algorithm disabling.", "A survived fixture does not establish application security or migration compatibility.", "Unsupported providers and baseline failures are inconclusive."]}
