import pytest

from aegisx.ext.primitives import SymmetricEncryptionKey


def test_bytes_coercion():
    k = SymmetricEncryptionKey(b'secret')
    assert bytes(k) == b'secret'


def test_eq():
    assert SymmetricEncryptionKey(b'secret') == SymmetricEncryptionKey(b'secret')
    assert SymmetricEncryptionKey(b'secret') != SymmetricEncryptionKey.generate(32)
    assert SymmetricEncryptionKey(b'secret') != b'secret'