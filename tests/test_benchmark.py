import json
import pytest
from pqdrill.benchmark import benchmark
from pqdrill.backend import BackendError, OpenSSL
from pqdrill.discovery import scan
from pqdrill.reporting import render

class Stub:
    def capabilities(self): return {'openssl':'stub'}
    def exercise(self, operation, algorithm, retired, *, timings=False):
        assert timings
        if algorithm=='ML-KEM-768': raise BackendError('unsupported')
        return {'timings_ms':{'keygen':2.0,'sign':1.0},'signature_bytes':256}

def test_benchmark_partial():
    report=benchmark(Stub(),['RSA','ML-KEM-768'],3)
    assert report['results'][0]['phases']['sign']=={'samples':3,'median_ms':1.0,'p95_ms':1.0}
    assert report['results'][1]['failed']==3 and report['results'][1]['status']=='inconclusive'

def test_benchmark_limits():
    for algs,n in [(['RSA'],0),(['RSA'],31),(['SHA-256'],1)]:
        with pytest.raises(ValueError): benchmark(Stub(),algs,n)

def test_real_benchmark():
    report=benchmark(OpenSSL(),['Ed25519'],2)
    assert report['results'][0]['completed']==2
    assert report['results'][0]['phases']['verify']['samples']==2

def test_report_benchmark(tmp_path):
    p=tmp_path/'data.json';p.write_text(json.dumps(benchmark(Stub(),['RSA'],1)))
    output=render(p)
    assert 'Measured operation latency' in output and 'Raw evidence JSON' in output
    assert scan(tmp_path)['excluded_generated_reports']==1

def test_context_labels(tmp_path):
    (tmp_path/'test_demo.py').write_text('# RSA\na="Ed25519"\n')
    (tmp_path/'app.json').write_text('{"algorithm":"RSA"}')
    r=scan(tmp_path)
    assert {x['context'] for x in r['findings']}=={'comment-only-line','test-file','configuration'}

def test_report_escapes(tmp_path):
    p=tmp_path/'data.json'; p.write_text(json.dumps({'kind':'application-drill','workflows':[{'id':'<script>alert(1)</script>','algorithm':'RSA','outcome':'blocked'}]}))
    assert '<script>' not in render(p)
