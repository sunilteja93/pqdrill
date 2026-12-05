import json
import pytest
from pqdrill.backend import BackendError, Retired, OpenSSL
from pqdrill.drill import run_drill, load_manifest, DEMO
from pqdrill.registry import blocked

class FakeBackend:
    def exercise(self, operation, algorithm, retired):
        if blocked(algorithm, retired):
            raise Retired("denied")
        return {"evidence": "test-double"}


def test_rsa_retirement():
    result = run_drill(FakeBackend(), DEMO, ["RSA"])
    assert result["counts"] == {"blocked": 1, "survived": 4, "inconclusive": 0}
    assert result["workflows"][0]["baseline"]["status"] == "passed"


def test_multi_retirement():
    result = run_drill(FakeBackend(), DEMO, ["rsa", "ecc", "ml-kem"])
    assert result["counts"]["blocked"] == 3


def test_baseline_failure_not_retirement():
    class Broken:
        def exercise(self, *args):
            raise BackendError("unsupported")
    result = run_drill(Broken(), DEMO, ["RSA"])
    assert result["counts"]["inconclusive"] == 5
    assert result["workflows"][0]["retirement"]["status"] == "not-run"


@pytest.mark.parametrize("item", [{"id":"a","operation":"exec","algorithm":"RSA"}, {"id":"a","operation":"signature","algorithm":"ML-KEM-768"}, {"id":"a","operation":"signature","algorithm":"RSA","command":"bad"}, {"id":"a\n","operation":"signature","algorithm":"RSA"}])
def test_reject_invalid_manifest(tmp_path, item):
    p = tmp_path / "manifest.json"
    p.write_text(json.dumps({"schema_version": 1, "workflows": [item]}))
    with pytest.raises(ValueError):
        load_manifest(p)


def test_duplicate_manifest_ids(tmp_path):
    p = tmp_path / "manifest.json"
    p.write_text(json.dumps({"schema_version": 1, "workflows": [DEMO[0], DEMO[0]]}))
    with pytest.raises(ValueError):
        load_manifest(p)


def test_unknown_target():
    with pytest.raises(ValueError):
        run_drill(FakeBackend(), DEMO, ["typo"])


def test_policy_denial_does_not_execute(monkeypatch):
    b = OpenSSL.__new__(OpenSSL)
    def no_execution(*args):
        pytest.fail("retired operation reached backend")
    monkeypatch.setattr(b, "run", no_execution)
    with pytest.raises(Retired):
        b.exercise("signature", "RSA", {"RSA"})
