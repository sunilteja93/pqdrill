"""Sample application test: release verification of a disposable model artifact."""
import subprocess
import pytest
from pqdrill.application import guarded_call, AlgorithmRetired


def run(*args):
    return subprocess.run(['openssl', *map(str,args)], check=True, capture_output=True)


@pytest.mark.parametrize('algorithm', ['RSA', 'ML-DSA-65'])
def test_model_release(tmp_path, algorithm):
    artifact = tmp_path / 'model.bin'
    artifact.write_bytes(b'example model artifact, version 1')
    key, pub, sig = [tmp_path / n for n in ('key.pem','pub.pem','model.sig')]
    opts = ['-pkeyopt','rsa_keygen_bits:2048'] if algorithm == 'RSA' else []
    def sign_and_verify():
        run('genpkey','-algorithm',algorithm,*opts,'-out',key)
        run('pkey','-in',key,'-pubout','-out',pub)
        run('pkeyutl','-sign','-rawin','-inkey',key,'-in',artifact,'-out',sig)
        run('pkeyutl','-verify','-rawin','-pubin','-inkey',pub,'-in',artifact,'-sigfile',sig)
        artifact.write_bytes(b'altered model artifact')
        result = subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',str(pub),'-in',str(artifact),'-sigfile',str(sig)], capture_output=True)
        assert result.returncode == 1
    try:
        guarded_call('model-release', algorithm, sign_and_verify)
    except AlgorithmRetired:
        pytest.skip('Expected policy denial; recorded by PQDrill')
