"""Bounded, read-only heuristic scanning; never emits matched source text."""
import json
import tokenize
import io
import os
import re
import stat
from collections import Counter
from pathlib import Path
from .registry import REGISTRY

RULES = [
    ("RSA", r"\b(?:RSA|RSAEncryption|RSAKey|RS256|RS384|RS512|PS256|PS384|PS512|SHA(?:256|384|512)withRSA|ssh-rsa|rsa-sha2-(?:256|512)|rsa\.generate_private_key|generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa)\b"),
    ("ECDSA", r"\b(?:ECDSA|ES256|ES384|ES512|secp256r1|secp384r1)\b"),
    ("ECDH", r"\b(?:ECDH|ECDHE)\b"),
    ("X25519", r"\bX25519\b"), ("Ed25519", r"\b(?:Ed25519|ssh-ed25519|EdDSA)\b"),
    ("DSA", r"(?<![-\w])DSA\b"),
    ("AES-256-GCM", r"\bAES[-_]256[-_]GCM\b"),
    ("SHA-256", r"\bSHA[-_]?256\b"), ("SHA-1", r"\bSHA[-_]?1\b"), ("MD5", r"\bMD5\b"),
] + [(n, r"\b" + re.escape(n) + r"\b") for n, a in REGISTRY.items() if a.posture in {"pqc-standard", "hybrid"}]
COMPILED = [(n, re.compile(p, re.I)) for n, p in RULES]
# Do not scan private key material, .env files, or arbitrary binary files.
SUFFIX = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".rs", ".c", ".h", ".cpp", ".cs", ".rb", ".php", ".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".xml", ".properties", ".sh"}
EXCLUDE = {".git", ".venv", "venv", "node_modules", "vendor", "build", "dist", "__pycache__", ".pytest_cache", ".tox", ".mypy_cache"}
PEM_KEY = re.compile(r"-----BEGIN [^-\r\n]*PRIVATE KEY-----")

def generated_report(obj):
    if not isinstance(obj, dict):
        return False
    fields = {"inventory": "findings", "policy": "flagged", "migration-plan": "actions", "retirement-drill": "workflows", "application-drill": "workflows", "benchmark": "results"}
    kind = obj.get("kind")
    if isinstance(kind, str) and kind in fields and obj.get("schema_version") == 1 and isinstance(obj.get(fields[kind]), list) and isinstance(obj.get("limitations"), list):
        return True
    metadata = obj.get("metadata")
    properties = metadata.get("properties") if isinstance(metadata, dict) else None
    return obj.get("bomFormat") == "CycloneDX" and isinstance(properties, list) and any(isinstance(prop, dict) and prop.get("name") == "pqdrill:coverage" for prop in properties)

def scan(root: Path, max_bytes: int = 1_000_000, max_files: int = 10_000) -> dict:
    root = root.absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("scan requires a non-symlink directory")
    if not 1 <= max_bytes <= 20_000_000 or not 1 <= max_files <= 100_000:
        raise ValueError("scan limits out of range")
    findings, skipped = [], Counter()
    scanned = considered = excluded_reports = 0
    truncated = False
    def walk_error(_):
        skipped["directory-error"] += 1
    for base, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE and not Path(base, d).is_symlink() and not d.startswith("."))
        for fname in sorted(files):
            path = Path(base, fname)
            if path.suffix.lower() not in SUFFIX or fname.startswith("."):
                continue
            if considered >= max_files:
                truncated = True
                break
            considered += 1
            try:
                if path.is_symlink() or not stat.S_ISREG(path.lstat().st_mode):
                    skipped["not-regular"] += 1
                    continue
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                fd = os.open(path, flags)
                with os.fdopen(fd, "rb") as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        skipped["not-regular"] += 1
                        continue
                    data = handle.read(max_bytes + 1)
                if len(data) > max_bytes:
                    skipped["size-limit"] += 1
                    continue
                text = data.decode("utf-8")
                if "\x00" in text or PEM_KEY.search(text):
                    skipped["binary-or-private-key"] += 1
                    continue
            except (OSError, UnicodeError):
                skipped["unreadable"] += 1
                continue
            if path.suffix.lower() == ".json":
                try:
                    obj = json.loads(text)
                except (ValueError, RecursionError):
                    obj = None
                if generated_report(obj):
                    excluded_reports += 1
                    continue
            scanned += 1
            rel = path.relative_to(root).as_posix()
            parts = Path(rel).parts
            is_test = any(part in {"tests", "test"} for part in parts[:-1]) or fname.startswith("test_") or fname.endswith("_test.py")
            comments = set()
            if path.suffix.lower() == ".py":
                try:
                    comments = {t.start[0] for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type == tokenize.COMMENT and not t.line[:t.start[1]].strip()}
                except (tokenize.TokenError, SyntaxError):
                    pass
            # Python comments and strings are not reliably distinguished by regex;
            # all findings explicitly remain candidates, never proof of execution.
            for lineno, line in enumerate(text.splitlines(), 1):
                for name, pattern in COMPILED:
                    if pattern.search(line):
                        a = REGISTRY[name]
                        context = "comment-only-line" if lineno in comments else "test-file" if is_test else "example-file" if "examples" in parts[:-1] else "configuration" if path.suffix.lower() in {".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".xml", ".properties"} else "source-reference"
                        findings.append({"path": rel, "line": lineno, "algorithm": name, "family": a.family, "purpose": a.purpose, "posture": a.posture, "recommendation": a.replacement, "evidence": "text-pattern", "confidence": "candidate", "context": context})
                if len(findings) >= 100_000:
                    truncated = True
                    break
            if truncated:
                break
        if truncated:
            break
    return {"schema_version": 1, "kind": "inventory", "files_scanned": scanned, "files_considered": considered, "excluded_generated_reports": excluded_reports, "skipped": dict(skipped), "truncated": truncated, "findings": findings, "limitations": ["Text-pattern candidates only; context labels are heuristic, not proof of runtime use or absence.", "Excluded directories, recognized generated reports, unsupported formats and dependencies are not inventoried.", "Run on a stable, trusted checkout; not hardened against concurrent path replacement."]}

def assess(report: dict, profile: str) -> dict:
    if profile != "pqc":
        raise ValueError("unknown policy profile")
    flagged = [f for f in report["findings"] if f["posture"] in {"quantum-vulnerable", "legacy"}]
    incomplete = report["truncated"] or bool(report["skipped"]) or not report["files_scanned"]
    return {"schema_version": 1, "kind": "policy", "profile": profile, "status": "review-required" if flagged else ("inconclusive" if incomplete else "no-candidates-found"), "flagged": flagged, "incomplete_scan": incomplete, "limitations": report["limitations"] + ["No result certifies PQ security or compliance."]}

def cbom(report: dict) -> dict:
    # Minimal CycloneDX 1.6 crypto components with candidate occurrences in properties.
    components = []
    grouped = {}
    for f in report["findings"]:
        grouped.setdefault(f["algorithm"], []).append(f'{f["path"]}:{f["line"]}')
    for name, locations in sorted(grouped.items()):
        a = REGISTRY[name]
        components.append({"type": "cryptographic-asset", "bom-ref": "algorithm:" + name, "name": name, "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": a.primitive}}, "properties": [{"name": "pqdrill:evidence", "value": "heuristic-candidate"}] + [{"name": "pqdrill:location", "value": loc} for loc in locations]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"properties": [{"name": "pqdrill:coverage", "value": "partial-heuristic-inventory"}]}, "components": components}


def migration_plan(report: dict) -> dict:
    grouped = {}
    for f in report["findings"]:
        if f["posture"] not in {"quantum-vulnerable", "legacy"}:
            continue
        grouped.setdefault(f["algorithm"], []).append({"path": f["path"], "line": f["line"]})
    actions = []
    for name, locations in sorted(grouped.items()):
        a = REGISTRY[name]
        actions.append({"algorithm": name, "purpose": a.purpose, "candidate_count": len(locations), "locations": locations, "next_step": a.replacement, "required_validation": ["Confirm actual runtime use and data sensitivity", "Select protocol-compatible replacement and verify peer interoperability", "Test rollback, key rotation and downgrade resistance in staging"]})
    return {"schema_version": 1, "kind": "migration-plan", "actions": actions, "prioritization": "Unranked candidates; prioritize long-lived confidential data, trust anchors and operational criticality after owner review.", "limitations": report["limitations"] + ["Not an automated remediation plan or compliance determination."]}
