"""Stable CLI: JSON reports to stdout; diagnostics to stderr."""
import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .backend import OpenSSL, BackendError
from .discovery import scan, assess, cbom, migration_plan
from .drill import DEMO, load_manifest, run_drill
from .application import run_application
from .benchmark import benchmark, DEFAULT_ALGORITHMS
from .reporting import initialize, save, render, DEFAULT

def parser():
    p = argparse.ArgumentParser(prog="pqdrill", description="Local cryptographic inventory and controlled retirement drills")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--openssl", default="openssl", help="trusted OpenSSL executable (default: PATH)")
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("scan", "verify", "plan"):
        s = sub.add_parser(name)
        s.add_argument("path", type=Path)
        s.add_argument("--max-files", type=int, default=10_000)
        s.add_argument("--max-bytes", type=int, default=1_000_000)
        if name == "scan":
            s.add_argument("--format", choices=["json", "cbom"], default="json")
        elif name == "verify":
            s.add_argument("--profile", choices=["pqc"], default="pqc")
    d = sub.add_parser("drill")
    sources = d.add_mutually_exclusive_group(required=True)
    sources.add_argument("--profile", choices=["ai-infrastructure"])
    sources.add_argument("--manifest", type=Path)
    sources.add_argument("--run", help="explicit trusted local test command; instrument with guarded_call")
    d.add_argument("--timeout", type=int, default=60)
    d.add_argument("--retire", action="append", required=True)
    sub.add_parser("init")
    r = sub.add_parser("report")
    r.add_argument("--format", choices=["html"], default="html")
    r.add_argument("--input", type=Path, default=DEFAULT)
    b = sub.add_parser("benchmark", help="measure verified disposable OpenSSL operations")
    b.add_argument("--algorithm", action="append")
    b.add_argument("--iterations", type=int, default=5)
    sub.add_parser("capabilities")
    t = sub.add_parser("tls", help="probe one authorized TLS endpoint")
    t.add_argument("host")
    t.add_argument("--port", type=int, default=443)
    t.add_argument("--ca-file")
    t.add_argument("--group", choices=["X25519MLKEM768", "X25519"], default="X25519MLKEM768")
    return p

def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "init":
            result, code = initialize(), 0
        elif args.command == "report":
            print(render(args.input))
            return 0
        elif args.command == "drill" and args.run is not None:
            result = run_application(args.run, args.retire, args.timeout)
            save(result)
            code = 2 if result["incomplete"] else 1 if result["counts"]["blocked"] else 0
        elif args.command in {"scan", "verify", "plan"}:
            inventory = scan(args.path, args.max_bytes, args.max_files)
            if args.command == "scan":
                result = cbom(inventory) if args.format == "cbom" else inventory
                code = 2 if inventory["truncated"] or inventory["skipped"] or not inventory["files_scanned"] else 0
            elif args.command == "plan":
                result = migration_plan(inventory)
                code = 2 if inventory["truncated"] or inventory["skipped"] or not inventory["files_scanned"] else 0
            else:
                result = assess(inventory, args.profile)
                code = 2 if result["incomplete_scan"] else 1 if result["flagged"] else 0
        else:
            backend = OpenSSL(args.openssl)
            if args.command == "capabilities":
                result, code = backend.capabilities(), 0
            elif args.command == "benchmark":
                result = benchmark(backend, args.algorithm or DEFAULT_ALGORITHMS, args.iterations)
                code = 2 if any(r["failed"] for r in result["results"]) else 0
                save(result)
            elif args.command == "tls":
                result = backend.tls_probe(args.host, args.port, args.ca_file, args.group)
                code = 0 if result["status"] == "verified" else 2
            else:
                workflows = load_manifest(args.manifest) if args.manifest else DEMO
                result = run_drill(backend, workflows, args.retire)
                code = 2 if result["counts"]["inconclusive"] else 1 if result["counts"]["blocked"] else 0
                save(result)
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return code
    except (BackendError, ValueError, OSError) as exc:
        print(f"pqdrill: {exc}", file=sys.stderr)
        return 2
