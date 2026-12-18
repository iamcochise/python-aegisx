import pytest

from aegisx.ext.primitives import InvalidSignature
from aegisx.ext.primitives import SLHDSAPrivateKey
from aegisx.ext.primitives import SLHDSAPublicKey


@pytest.mark.parametrize("alg", [
    'sha2_128s',
    'sha2_128f',
    'sha2_192s',
    'sha2_192f',
    'sha2_256s',
    'sha2_256f',
    'shake_128s',
    'shake_128f',
    'shake_192s',
    'shake_192f',
    'shake_256s',
    'shake_256f',
])
def test_sign_and_verify(alg: SLHDSAPrivateKey.DigestModLiteral):
    m = b'Hello word'
    k = SLHDSAPrivateKey.generate(alg)
    p = k.public_key()
    s = k.sign(m)
    p.verify(s, m)
    with pytest.raises(InvalidSignature):
        k.verify(s + b'a', m)
    with pytest.raises(InvalidSignature):
        k.verify(s, m + b'a')


@pytest.mark.parametrize("alg", [
    'sha2_128s',
    'sha2_128f',
    'sha2_192s',
    'sha2_192f',
    'sha2_256s',
    'sha2_256f',
    'shake_128s',
    'shake_128f',
    'shake_192s',
    'shake_192f',
    'shake_256s',
    'shake_256f',
])
def test_from_bytes(alg: SLHDSAPrivateKey.DigestModLiteral):
    k1 = SLHDSAPrivateKey.generate(alg)
    p1 = k1.public_key()

    k2 = SLHDSAPrivateKey.from_private_bytes(k1.private_bytes_raw(), k1.params)
    assert k1 != None
    assert k1 == k2

    p2 = SLHDSAPublicKey.from_public_bytes(p1.public_bytes_raw(), p1.params)
    assert p2 != None
    assert p1 == p2