"""Bounded wall-clock timing of verified disposable OpenSSL CLI operations."""
import math
import platform
from statistics import median
from .backend import SIGN, KEM, BackendError
from .registry import canonical

DEFAULT_ALGORITHMS = ['RSA', 'Ed25519', 'ML-DSA-65', 'SLH-DSA-SHA2-128s', 'ML-KEM-768']

def benchmark(backend, algorithms, iterations=5):
    if not 1 <= iterations <= 30 or not 1 <= len(algorithms) <= 10:
        raise ValueError('benchmark requires 1–30 iterations and 1–10 algorithms')
    names = list(dict.fromkeys(canonical(x) for x in algorithms))
    if any(n not in SIGN | KEM for n in names):
        raise ValueError('algorithm has no benchmark adapter')
    rows = []
    for name in names:
        samples, failures = {}, 0
        sizes = []
        for _ in range(iterations):
            try:
                result = backend.exercise('signature' if name in SIGN else 'kem', name, set(), timings=True)
            except BackendError:
                failures += 1
                continue
            for key, value in result['timings_ms'].items():
                samples.setdefault(key, []).append(value)
            sizes.append(result.get('signature_bytes', result.get('ciphertext_bytes')))
        rows.append({'algorithm':name,'operation':'signature' if name in SIGN else 'kem', 'completed':iterations-failures,'failed':failures,'status':'inconclusive' if failures else 'measured','output_bytes':sorted(set(sizes)), 'phases':{k:{'samples':len(v),'median_ms':round(median(v),3),'p95_ms':round(sorted(v)[math.ceil(.95*len(v))-1],3)} for k,v in samples.items()}})
    return {'schema_version':1,'kind':'benchmark','iterations':iterations,'openssl':backend.capabilities()['openssl'],'environment':{'system':platform.system(),'architecture':platform.machine(),'python':platform.python_version()},'results':rows,'limitations':['Wall-clock OpenSSL subprocess timings include process startup and file I/O; not primitive-only performance.', 'Disposable keys and tiny synthetic messages; no warmup, throughput, memory or production workload claims.', 'P95 uses nearest rank; small samples are descriptive only. Failed trials are not treated as successful measurements.', 'Algorithms and parameter sets do not necessarily offer equivalent security strength.']}
