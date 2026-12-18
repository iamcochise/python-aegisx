import pytest

from aegisx.ext.primitives import SymmetricSigningKey
from aegisx.ext.primitives import InvalidSignature


@pytest.mark.parametrize("digestmod", ['sha256', 'sha384', 'sha512'])
def test_sign_and_verify(digestmod: str):
    k = SymmetricSigningKey.generate()
    m = b'Hello world!'
    s = k.sign(m, digestmod)

    k.verify(s, m, digestmod)

    with pytest.raises(InvalidSignature):
        k.verify(b'', m, digestmod)

    with pytest.raises(InvalidSignature):
        k.verify(s, b'', digestmod)


def test_bytes_coercion():
    k = SymmetricSigningKey(b'secret')
    assert bytes(k) == b'secret'


def test_eq():
    assert SymmetricSigningKey(b'secret') == SymmetricSigningKey(b'secret')
    assert SymmetricSigningKey(b'secret') != SymmetricSigningKey(b'hello')
    assert SymmetricSigningKey(b'secret') != b'secret'