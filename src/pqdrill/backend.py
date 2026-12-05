"""Run established OpenSSL operations on generated, disposable material."""
import hmac
import ipaddress
import re
import shutil
import subprocess
import tempfile
from time import perf_counter_ns
from pathlib import Path
from .registry import canonical, blocked

class BackendError(RuntimeError):
    pass
class Retired(BackendError):
    pass

SIGN = {"RSA", "Ed25519", "ECDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"}
KEM = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
GROUP = "X25519MLKEM768"

class OpenSSL:
    def __init__(self, executable: str = "openssl", timeout: int = 20):
        self.exe = shutil.which(executable)
        if not self.exe:
            raise BackendError("OpenSSL executable not found")
        self.timeout = timeout

    def run(self, *args: str) -> subprocess.CompletedProcess:
        try:
            return subprocess.run([self.exe, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=self.timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BackendError("OpenSSL execution failed or timed out") from exc

    def checked(self, *args: str) -> bytes:
        result = self.run(*args)
        if result.returncode:
            # Never emit OpenSSL output (may contain operational or sensitive details).
            raise BackendError(f"OpenSSL {args[0]} failed (exit {result.returncode}); check provider and algorithm support")
        return result.stdout

    def capabilities(self) -> dict:
        version = self.checked("version").decode(errors="replace").strip()
        groups = self.run("list", "-tls-groups")
        sigs = self.run("list", "-signature-algorithms")
        kems = self.run("list", "-kem-algorithms")
        def advertised(result, name):
            return bool(re.search(rb"(?<![A-Za-z0-9_-])" + re.escape(name.encode()) + rb"(?![A-Za-z0-9_-])", result.stdout, re.I)) if result.returncode == 0 else None
        return {"kind": "capabilities", "openssl": version, "hybrid_group_advertised": advertised(groups, GROUP), "ml_dsa_65_advertised": advertised(sigs, "ML-DSA-65"), "ml_kem_768_advertised": advertised(kems, "ML-KEM-768"), "limitations": ["Provider listings are not successful operation tests or FIPS validation."]}

    def exercise(self, operation: str, name: str, retired: set[str], *, timings: bool = False) -> dict:
        name = canonical(name)
        if blocked(name, retired):
            raise Retired(f"{name} denied by drill policy")
        if operation == "signature" and name not in SIGN or operation == "kem" and name not in KEM or operation not in {"signature", "kem"}:
            raise ValueError(f"Unsupported operation/algorithm pair: {operation}/{name}")
        elapsed = {}
        def measure(label, function, *args):
            start = perf_counter_ns()
            result = function(*args)
            elapsed[label] = (perf_counter_ns() - start) / 1_000_000
            return result
        def evidence(result):
            return {**result, "timings_ms": elapsed} if timings else result
        with tempfile.TemporaryDirectory(prefix="pqdrill-") as d:
            key, pub, msg, sig, altered, ct, secret1, secret2 = [str(Path(d, n)) for n in ("key.pem", "pub.pem", "message", "sig", "altered", "ciphertext", "secret1", "secret2")]
            alg = "EC" if name == "ECDSA" else name
            options = ["-pkeyopt", "rsa_keygen_bits:2048"] if name == "RSA" else (["-pkeyopt", "ec_paramgen_curve:P-256"] if name == "ECDSA" else [])
            measure("keygen", self.checked, "genpkey", "-algorithm", alg, *options, "-out", key)
            measure("public_key_export", self.checked, "pkey", "-in", key, "-pubout", "-out", pub)
            if operation == "signature":
                Path(msg).write_bytes(b"pqdrill synthetic artifact v1\n")
                Path(altered).write_bytes(b"pqdrill altered artifact v1\n")
                measure("sign", self.checked, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", msg, "-out", sig)
                measure("verify", self.checked, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", msg, "-sigfile", sig)
                negative = self.run("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", altered, "-sigfile", sig)
                if negative.returncode != 1:
                    raise BackendError("Tampered signature test did not return expected verification failure")
                return evidence({"evidence": "openssl-executed", "valid_signature_verified": True, "altered_message_rejected": True, "signature_bytes": Path(sig).stat().st_size})
            measure("encapsulate", self.checked, "pkeyutl", "-encap", "-pubin", "-inkey", pub, "-out", ct, "-secret", secret1)
            measure("decapsulate", self.checked, "pkeyutl", "-decap", "-inkey", key, "-in", ct, "-secret", secret2)
            s1, s2 = Path(secret1).read_bytes(), Path(secret2).read_bytes()
            if len(s1) != 32 or not hmac.compare_digest(s1, s2):
                raise BackendError("KEM shared secret mismatch")
            return evidence({"evidence": "openssl-executed", "shared_secret_matched": True, "ciphertext_bytes": Path(ct).stat().st_size})

    def tls_probe(self, host: str, port: int = 443, ca_file: str | None = None, group: str = GROUP) -> dict:
        # One explicit destination; no crawling. TLS 1.3, strict peer authentication.
        if not 1 <= port <= 65535 or group not in {GROUP, "X25519"}:
            raise ValueError("invalid port or TLS group")
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        if addr is None and (len(host) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in host.split("."))):
            raise ValueError("host must be an ASCII DNS name or IP address")
        dest = f"[{host}]:{port}" if addr and addr.version == 6 else f"{host}:{port}"
        identity = ["-verify_ip", host] if addr else ["-servername", host, "-verify_hostname", host]
        ca = ["-CAfile", ca_file] if ca_file else []
        res = self.run("s_client", "-connect", dest, *identity, "-verify_return_error", "-tls1_3", "-groups", group, "-brief", *ca)
        output = (res.stdout + res.stderr).decode(errors="replace")
        # With a single offered group, a verified TLS 1.3 connection establishes group support.
        verified = res.returncode == 0 and bool(re.search(r"Verification: OK\s*$", output, re.M)) and bool(re.search(r"Protocol version: TLSv1\.3\s*$", output, re.M))
        return {"kind": "tls-probe", "host": host, "port": port, "offered_group": group, "status": "verified" if verified else "inconclusive", "negotiated_group": group if verified else None, "openssl_exit_code": res.returncode, "limitations": ["One verified connection, not a complete TLS configuration audit.", "Hybrid key agreement does not prove post-quantum certificate authentication.", "Failure may be due to networking, trust, server configuration or local provider support."]}
