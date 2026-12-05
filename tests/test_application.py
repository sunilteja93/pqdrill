import json
import shlex
import sys
from pathlib import Path
from pqdrill.application import run_application
from pqdrill.cli import main
from pqdrill.discovery import scan


def command(tmp_path, body):
    script = tmp_path / 'app.py'
    script.write_text(body)
    # The source package is importable from the child even without editable install.
    root = Path(__file__).resolve().parents[1] / 'src'
    script.write_text(f'import sys\nsys.path.insert(0, {str(root)!r})\n'+body)
    return shlex.join([sys.executable, str(script)])


def test_instrumented_retirement(tmp_path):
    cmd = command(tmp_path, 'from pqdrill.application import guarded_call, AlgorithmRetired\ntry:\n guarded_call("a", "RSA", lambda: 1)\nexcept AlgorithmRetired:\n pass\nguarded_call("b", "ML-DSA-65", lambda: 2)\n')
    r = run_application(cmd, ['RSA'])
    assert r['counts'] == {'blocked':1,'survived':1,'inconclusive':0}
    assert not r['incomplete']


def test_no_instrumentation_inconclusive(tmp_path):
    assert run_application(command(tmp_path, 'pass\n'), ['RSA'])['incomplete']


def test_failed_baseline(tmp_path):
    r = run_application(command(tmp_path, 'raise RuntimeError()\n'), ['RSA'])
    assert r['incomplete'] and r['baseline_exit_code'] != 0


def test_cli_report(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(['init']) == 0
    capsys.readouterr()
    cmd = command(tmp_path, 'from pqdrill.application import guarded_call\nguarded_call("a", "RSA", lambda: 1)\n')
    assert main(['drill','--run',cmd,'--retire','RSA']) == 1
    capsys.readouterr()
    assert main(['report']) == 0
    assert 'blocked' in capsys.readouterr().out


def test_scan_generated(tmp_path):
    (tmp_path/'app.py').write_text('RSA')
    (tmp_path/'report.json').write_text(json.dumps({'kind':'inventory','schema_version':1,'findings':[{'algorithm':'RSA'}],'limitations':[]}))
    report=scan(tmp_path)
    assert report['excluded_generated_reports']==1
    assert len(report['findings'])==1


def test_partial_denials_inconclusive(tmp_path):
    cmd = command(tmp_path, 'from pqdrill.application import guarded_call, AlgorithmRetired\ntry:\n for _ in range(2): guarded_call("a", "RSA", lambda: 1)\nexcept AlgorithmRetired:\n pass\n')
    r = run_application(cmd, ['RSA'])
    assert r['incomplete'] and r['counts']['inconclusive'] == 1
