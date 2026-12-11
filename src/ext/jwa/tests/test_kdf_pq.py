import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwa.bases import KeyAgreementAlgorithm


# See https://datatracker.ietf.org/doc/draft-ietf-cose-pqc-kem/01/
@pytest.mark.parametrize("alg,k1,k2", [
    (JSONWebAlgorithm.get('ML-KEM-768'), mlkem.MLKEM768PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate()),
    (JSONWebAlgorithm.get('ML-KEM-1024'), mlkem.MLKEM1024PrivateKey.generate(), mlkem.MLKEM1024PrivateKey.generate()),
    (JSONWebAlgorithm.get('ML-KEM-768+A192KW'), mlkem.MLKEM768PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate()),
    (JSONWebAlgorithm.get('ML-KEM-1024+A256KW'), mlkem.MLKEM1024PrivateKey.generate(), mlkem.MLKEM1024PrivateKey.generate()),
])
@pytest.mark.parametrize("enc", [
    JSONWebAlgorithm.get('A128GCM'),
    JSONWebAlgorithm.get('A192GCM'),
    JSONWebAlgorithm.get('A256GCM'),
    JSONWebAlgorithm.get('A128CBC-HS256'),
    JSONWebAlgorithm.get('A192CBC-HS384'),
    JSONWebAlgorithm.get('A256CBC-HS512'),
])
def test_key_derivation_pq_kem(
    alg: KeyAgreementAlgorithm,
    k1: mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey,
    k2: mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey,
    enc: JSONWebAlgorithm
):
    assert type(k1) == type(k2)
    s1 = alg.derive(
        enc=enc,
        k=k2.public_key(),
    )
    s2 = alg.derive(
        enc=enc,
        k=k2,
        p=s1.ct,
    )
    assert bytes(s1) == bytes(s2)