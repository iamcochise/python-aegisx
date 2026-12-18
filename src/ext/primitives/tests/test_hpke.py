import pytest
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.serialization import NoEncryption
from cryptography.hazmat.primitives.serialization import PrivateFormat

from aegisx.ext.primitives import MLKEM768X25519PrivateKey
from aegisx.ext.primitives import MLKEM1024P384PrivateKey


@pytest.mark.parametrize("k", [
    MLKEM768X25519PrivateKey.generate(),
    MLKEM1024P384PrivateKey.generate()
])
@pytest.mark.parametrize("kdf", [
    hpke.KDF.HKDF_SHA256,
    hpke.KDF.HKDF_SHA384,
    hpke.KDF.HKDF_SHA512,
    hpke.KDF.SHAKE128,
    hpke.KDF.SHAKE256
])
@pytest.mark.parametrize("aead", [
    hpke.AEAD.AES_128_GCM,
    hpke.AEAD.AES_256_GCM,
    hpke.AEAD.CHACHA20_POLY1305
])
def test_encrypt_and_decrypt(k: MLKEM768X25519PrivateKey, kdf: hpke.KDF, aead: hpke.AEAD):
    pt = b'Hello world!'
    p = k.public_key()
    ct = p.encrypt(pt, kdf, aead)
    assert k.decrypt(ct, kdf, aead) == pt

@pytest.mark.parametrize("k1", [
    MLKEM768X25519PrivateKey.generate(),
    MLKEM1024P384PrivateKey.generate()
])
def test_export_and_import(k1: MLKEM768X25519PrivateKey | MLKEM1024P384PrivateKey):
    s = k1.private_bytes_raw()
    k2 = k1.from_seed_bytes(s)
    assert k2.private_bytes_raw() == s
    assert k2.q.private_bytes_raw() == k1.q.private_bytes_raw()

    assert k1.t.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())\
        == k2.t.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())

    p1 = k1.public_key()
    p2 = k2.public_key()
    assert p1.public_bytes_raw() == p2.public_bytes_raw()


@pytest.mark.parametrize("k", [
    MLKEM768X25519PrivateKey.generate(),
    MLKEM1024P384PrivateKey.generate()
])
def test_from_public_bytes(k: MLKEM768X25519PrivateKey | MLKEM1024P384PrivateKey):
    p1 = k.public_key()
    p2 = type(p1).from_public_bytes(p1.public_bytes_raw())
    assert p1 == p2