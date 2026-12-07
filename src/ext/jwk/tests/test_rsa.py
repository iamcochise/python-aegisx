import pydantic
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from aegisx.ext.jwk.models import RSAPrivateKey
from aegisx.ext.jwk.models import RSAPublicKey
from aegisx.ext.jwk.models import JSONWebKey

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.mark.parametrize("k1,cls", [
    (key.public_key(), RSAPublicKey),
    (key, RSAPrivateKey)
])
def test_initialize_from_backend(
    k1: rsa.RSAPublicKey | rsa.RSAPrivateKey,
    cls: RSAPublicKey | RSAPrivateKey
):
    k2 = JSONWebKey.model_validate({'key': k1})
    assert isinstance(k2.root, cls) # type: ignore


def test_key_size_must_be_at_least_2048():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2047)
    p = k.public_key()

    with pytest.raises(pydantic.ValidationError):
        JSONWebKey.model_validate({'key': k})

    with pytest.raises(pydantic.ValidationError):
        JSONWebKey.model_validate({'key': p})


@pytest.mark.parametrize("k1,is_public", [
    (key.public_key(), True),
    (key, False)
])
def test_is_public(k1: RSAPublicKey | RSAPrivateKey, is_public: bool):
    k2 = JSONWebKey.model_validate({'key': k1})
    assert k2.is_public() == is_public
    assert k2.is_private() != is_public


@pytest.mark.parametrize("k1", [key])
def test_as_public(k1: RSAPrivateKey):
    k2 = JSONWebKey.model_validate({'key': k1})
    assert k2.is_private()
    k3 = k2.as_public()
    assert k3.is_public()


@pytest.mark.parametrize("k1", [key])
def test_private_key(k1: RSAPrivateKey):
    k2 = JSONWebKey.model_validate({'key': k1})
    k3 = k2.root.private_key()
    assert isinstance(k3, rsa.RSAPrivateKey)


@pytest.mark.parametrize("k1", [key])
def test_public_key(k1: RSAPrivateKey):
    k2 = JSONWebKey.model_validate({'key': k1.public_key()})
    k3 = k2.root.public_key()
    assert isinstance(k3, rsa.RSAPublicKey)