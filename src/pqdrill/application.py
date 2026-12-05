"""Opt-in application instrumentation. Only trusted local test commands."""
import json
import os
import re
import shlex
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from .registry import canonical, blocked, retirement


class AlgorithmRetired(RuntimeError):
    pass


def guarded_call(workflow, algorithm, operation, *args, **kwargs):
    """Run a callable after policy check; log only labels and outcome, not data.

    Instrument every relevant operation explicitly. This is not a sandbox.
    """
    name = canonical(algorithm)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", workflow):
        raise ValueError("invalid workflow label")
    path = os.environ.get("PQDRILL_EVENT_FILE")
    targets = {retirement(x) for x in json.loads(os.environ.get("PQDRILL_RETIRED", "[]"))} if path else set()
    def log(status):
        if path:
            data = (json.dumps({"workflow": workflow, "algorithm": name, "status": status}) + "\n").encode()
            with open(path, "ab", buffering=0) as f:
                f.write(data)
    if blocked(name, targets):
        log("denied")
        raise AlgorithmRetired(f"{name} denied by test policy")
    try:
        result = operation(*args, **kwargs)
    except BaseException:
        log("error")
        raise
    log("completed")
    return result


def run_application(command, retire, timeout=60):
    argv = shlex.split(command)
    if not argv or not 1 <= timeout <= 600:
        raise ValueError("expected a command and timeout between 1 and 600 seconds")
    targets = sorted({retirement(x) for x in retire})
    if not targets:
        raise ValueError("at least one retirement target required")
    with tempfile.TemporaryDirectory(prefix="pqdrill-app-") as tmp:
        def execute(phase, policy):
            path = Path(tmp, phase + ".jsonl")
            path.touch(mode=0o600)
            env = dict(os.environ, PQDRILL_EVENT_FILE=str(path), PQDRILL_RETIRED=json.dumps(policy))
            try:
                result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
                code = result.returncode
            except (OSError, subprocess.TimeoutExpired):
                code = None
            with path.open("rb") as f:
                raw = f.read(2_000_001)
            if len(raw) > 2_000_000:
                return {"exit_code": code, "events": [], "invalid_evidence": True}
            events = []
            try:
                for line in raw.splitlines():
                    item = json.loads(line)
                    if not isinstance(item, dict) or set(item) != {"workflow", "algorithm", "status"} or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", item["workflow"]) or canonical(item["algorithm"]) != item["algorithm"] or item["status"] not in {"completed", "denied", "error"}:
                        raise ValueError("invalid event")
                    events.append(item)
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                return {"exit_code": code, "events": [], "invalid_evidence": True}
            return {"exit_code": code, "events": events, "invalid_evidence": False}
        base = execute("baseline", [])
        second = execute("retirement", targets) if base["exit_code"] == 0 and not base["invalid_evidence"] and base["events"] else {"exit_code": None, "events": [], "invalid_evidence": False}
    def counts(phase, status):
        return Counter((e["workflow"], e["algorithm"]) for e in phase["events"] if e["status"] == status)
    b = counts(base, "completed")
    r = counts(second, "completed")
    d = counts(second, "denied")
    err = counts(base, "error") + counts(second, "error")
    rows = []
    for key in sorted(set(b) | set(r) | set(d) | set(err)):
        expected_denial = blocked(key[1], set(targets))
        if err[key] or not b[key] or base["exit_code"] != 0 or second["invalid_evidence"]:
            outcome = "inconclusive"
        elif expected_denial and d[key] == b[key] and not r[key]:
            outcome = "blocked"
        elif not expected_denial and r[key] == b[key] and not d[key] and second["exit_code"] == 0:
            outcome = "survived"
        else:
            outcome = "inconclusive"
        rows.append({"id": key[0], "algorithm": key[1], "baseline_completed": b[key], "retirement_completed": r[key], "retirement_denied": d[key], "outcome": outcome})
    summary = {k: sum(x["outcome"] == k for x in rows) for k in ("blocked", "survived", "inconclusive")}
    incomplete = (not rows or base["exit_code"] != 0 or base["invalid_evidence"] or second["invalid_evidence"] or second["exit_code"] is None or bool(summary["inconclusive"]) or (second["exit_code"] != 0 and not summary["blocked"]))
    return {"schema_version": 1, "kind": "application-drill", "retired": targets, "workflows": rows, "counts": summary, "baseline_exit_code": base["exit_code"], "retirement_exit_code": second["exit_code"], "incomplete": incomplete, "limitations": ["Only explicitly instrumented guarded_call operations are observed. Labels and events are trusted application assertions, not independently verified cryptography.", "No global interception, sandbox, or complete coverage guarantee; uninstrumented paths are invisible.", "Run trusted tests in a disposable environment; commands run twice and may have side effects. Child processes must terminate before the command returns.", "A blocked operation does not prove why the entire test suite failed; surviving means only observed calls completed and the retirement command exited successfully."]}
