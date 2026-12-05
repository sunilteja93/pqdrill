import json
from pqdrill.cli import main


def test_cli_policy_gate(tmp_path, capsys):
    (tmp_path / "app.py").write_text("RSA")
    assert main(["verify", str(tmp_path)]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "review-required"


def test_cli_inconclusive(tmp_path, capsys):
    assert main(["verify", str(tmp_path)]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "inconclusive"


def test_cli_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "missing")]) == 2
    assert "non-symlink" in capsys.readouterr().err


def test_plan_groups_candidates(tmp_path, capsys):
    (tmp_path / "app.py").write_text("RSA\nRSA\nML-DSA-65")
    assert main(["plan", str(tmp_path)]) == 0
    actions = json.loads(capsys.readouterr().out)["actions"]
    assert len(actions) == 1 and actions[0]["candidate_count"] == 2
