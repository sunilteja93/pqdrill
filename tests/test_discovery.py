import json
from pathlib import Path
from pqdrill.discovery import scan, assess, cbom
from pqdrill.registry import blocked, retirement


def test_inventory_candidates(tmp_path):
    (tmp_path / "app.py").write_text('sign("RS256")\nkem="ML-KEM-768"\nkey="X25519MLKEM768"\n')
    report = scan(tmp_path)
    assert {x["algorithm"] for x in report["findings"]} == {"RSA", "ML-KEM-768", "X25519MLKEM768"}
    assert report["findings"][0]["line"] == 1
    assert all(x["confidence"] == "candidate" for x in report["findings"])
    assert assess(report, "pqc")["status"] == "review-required"
    assert "sign(" not in json.dumps(report)


def test_skips_secret_and_symlink(tmp_path):
    (tmp_path / "secret.py").write_text("-----BEGIN PRIVATE KEY-----\nRSA private secret")
    (tmp_path / ".env").write_text("RSA secret")
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "source.py").write_text("Ed25519")
    (tmp_path / "symlink.py").symlink_to(tmp_path / "nested" / "source.py")
    report = scan(tmp_path)
    assert [f["path"] for f in report["findings"]] == ["nested/source.py"]
    assert report["skipped"] == {"binary-or-private-key": 1, "not-regular": 1}
    assert assess(report, "pqc")["incomplete_scan"]


def test_excludes_vendor(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("RSA")
    (tmp_path / "safe.py").write_text("print(1)")
    assert scan(tmp_path)["files_scanned"] == 1
    assert assess(scan(tmp_path), "pqc")["status"] == "no-candidates-found"


def test_size_and_count_limits(tmp_path):
    (tmp_path / "a.py").write_text("RSA" * 100)
    (tmp_path / "b.py").write_text("RSA")
    result = scan(tmp_path, max_bytes=10, max_files=1)
    assert result["truncated"] and result["skipped"]["size-limit"] == 1
    assert assess(result, "pqc")["status"] == "inconclusive"


def test_cbom_deduplicates(tmp_path):
    (tmp_path / "app.py").write_text("RSA\nRSA\nML-KEM-768")
    report = cbom(scan(tmp_path))
    assert report["specVersion"] == "1.6"
    assert len(report["components"]) == 2
    rsa = next(c for c in report["components"] if c["name"] == "RSA")
    assert len(rsa["properties"]) == 3


def test_empty_scan_not_green(tmp_path):
    assert assess(scan(tmp_path), "pqc")["status"] == "inconclusive"


def test_hybrid_policy():
    assert blocked("X25519MLKEM768", {retirement("ml-kem")})
    assert blocked("X25519MLKEM768", {retirement("ecc")})
    assert not blocked("ML-KEM-768", {retirement("RSA")})
