import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import x448
from cryptography.hazmat.primitives.asymmetric import x25519

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwa.bases import KeyAgreementAlgorithm


@pytest.mark.parametrize("apu", [
    b'',
    b'Sender',
    None
])
@pytest.mark.parametrize("apv", [
    b'',
    b'Receiver',
    None
])
@pytest.mark.parametrize("alg", [
    JSONWebAlgorithm.get('ECDH-ES'),
    JSONWebAlgorithm.get('ECDH-ES+A128KW'),
    JSONWebAlgorithm.get('ECDH-ES+A192KW'),
    JSONWebAlgorithm.get('ECDH-ES+A256KW'),
])
@pytest.mark.parametrize("enc", [
    JSONWebAlgorithm.get('A128GCM'),
    JSONWebAlgorithm.get('A192GCM'),
    JSONWebAlgorithm.get('A256GCM'),
    JSONWebAlgorithm.get('A128CBC-HS256'),
    JSONWebAlgorithm.get('A192CBC-HS384'),
    JSONWebAlgorithm.get('A256CBC-HS512'),
])
@pytest.mark.parametrize("k1,k2", [
    (ec.generate_private_key(ec.BrainpoolP256R1()), ec.generate_private_key(ec.BrainpoolP256R1())),
    (ec.generate_private_key(ec.BrainpoolP384R1()), ec.generate_private_key(ec.BrainpoolP384R1())),
    (ec.generate_private_key(ec.BrainpoolP512R1()), ec.generate_private_key(ec.BrainpoolP512R1())),
    (ec.generate_private_key(ec.SECP256K1()), ec.generate_private_key(ec.SECP256K1())),
    (ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())),
    (ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())),
    (ec.generate_private_key(ec.SECP521R1()), ec.generate_private_key(ec.SECP521R1())),
    (x448.X448PrivateKey.generate(), x448.X448PrivateKey.generate()),
    (x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()),
])
def test_key_derivation(
    k1: ec.EllipticCurvePrivateKey | x448.X448PrivateKey | x25519.X25519PrivateKey,
    k2: ec.EllipticCurvePrivateKey | x448.X448PrivateKey | x25519.X25519PrivateKey,
    alg: KeyAgreementAlgorithm,
    enc: JSONWebAlgorithm,
    apu: bytes | None,
    apv: bytes | None,
):
    s1 = alg.derive(
        enc=enc,
        k=k1,
        p=k2.public_key(),
        apu=apu,
        apv=apv
    )
    s2 = alg.derive(
        enc=enc,
        k=k2,
        p=k1.public_key(),
        apu=apu,
        apv=apv
    )
    assert bytes(s1) == bytes(s2)
