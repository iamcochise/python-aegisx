import pytest

from aegisx.ext.primitives import InvalidSignature
from aegisx.ext.primitives import SLHDSAPrivateKey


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