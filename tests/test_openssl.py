import os
import shutil
import socket
import subprocess
import time
import pytest
from pqdrill.backend import OpenSSL, BackendError
from pqdrill.drill import run_drill, DEMO

pytestmark = pytest.mark.skipif(not shutil.which("openssl") and os.environ.get("PQDRILL_REQUIRE_PQC") != "1", reason="OpenSSL not installed")


def pq_backend():
    b = OpenSSL()
    cap = b.capabilities()
    if not all(cap[k] for k in ("hybrid_group_advertised", "ml_dsa_65_advertised", "ml_kem_768_advertised")):
        if os.environ.get("PQDRILL_REQUIRE_PQC") == "1":
            pytest.fail("PQC backend required but unsupported")
        pytest.skip("OpenSSL 3.5+ PQC provider required")
    return b


def test_rsa_signature_real():
    report = OpenSSL().exercise("signature", "RSA", set())
    assert report["valid_signature_verified"] and report["altered_message_rejected"]


def test_real_pq_drill():
    report = run_drill(pq_backend(), DEMO, ["RSA"])
    assert report["counts"] == {"blocked": 1, "survived": 4, "inconclusive": 0}
    assert report["workflows"][3]["baseline"]["shared_secret_matched"]


def test_real_lattice_retirement():
    report = run_drill(pq_backend(), DEMO, ["ML-KEM", "ML-DSA"])
    assert report["counts"] == {"blocked": 2, "survived": 3, "inconclusive": 0}


def test_host_validation():
    with pytest.raises(ValueError):
        OpenSSL().tls_probe("-bad")


def test_hybrid_tls_loopback(tmp_path):
    b = pq_backend()
    key, cert = str(tmp_path / "key.pem"), str(tmp_path / "cert.pem")
    b.checked("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen([b.exe, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", cert, "-key", key, "-tls1_3", "-groups", "X25519MLKEM768", "-www", "-quiet"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                pytest.fail("test TLS server exited")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.03)
        result = b.tls_probe("127.0.0.1", port, cert)
        assert result["status"] == "verified", result
        assert result["negotiated_group"] == "X25519MLKEM768"
        assert b.tls_probe("127.0.0.1", port, cert, group="X25519")["status"] == "inconclusive"
        assert b.tls_probe("127.0.0.1", port)["status"] == "inconclusive"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
