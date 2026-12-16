import pytest

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.models import JSONWebKeySet
from aegisx.ext.jwk.types import ForbiddenKeyOperation
from aegisx.ext.jwk.types import ForbiddenKeyUse


@pytest.mark.parametrize("kid,alg", [
    ('rsa-sign-2048', JSONWebAlgorithm.get('RS256')),
    ('rsa-sign-2048', JSONWebAlgorithm.get('RS384')),
    ('rsa-sign-2048', JSONWebAlgorithm.get('RS512')),
    ('rsa-sign-2048', JSONWebAlgorithm.get('PS256')),
    ('rsa-sign-2048', JSONWebAlgorithm.get('PS384')),
    ('rsa-sign-2048', JSONWebAlgorithm.get('PS512')),
    ('ec-sign-es256', JSONWebAlgorithm.get('ES256')),
    ('ec-sign-es384', JSONWebAlgorithm.get('ES384')),
    ('ec-sign-es512', JSONWebAlgorithm.get('ES512')),
    ('ec-sign-bs256', JSONWebAlgorithm.get('BS256')),
    ('ec-sign-bs384', JSONWebAlgorithm.get('BS384')),
    ('ec-sign-bs512', JSONWebAlgorithm.get('BS512')),
    ('ed25519-sign', JSONWebAlgorithm.get('EdDSA')),
    ('ed25519-sign', JSONWebAlgorithm.get('Ed25519')),
    ('ed448-sign', JSONWebAlgorithm.get('EdDSA')),
    ('ed448-sign', JSONWebAlgorithm.get('Ed448')),
    ('sr25519-sign', JSONWebAlgorithm.get('Sr25519')),
    ('mldsa44-sign', JSONWebAlgorithm.get('ML-DSA-44')),
    ('mldsa65-sign', JSONWebAlgorithm.get('ML-DSA-65')),
    ('mldsa87-sign', JSONWebAlgorithm.get('ML-DSA-87')),
])
class TestCryptographicOperations:

    def test_sign_and_verify(self, kid: str, alg: JSONWebAlgorithm, jwks: JSONWebKeySet):
        k1 = jwks[kid]
        m = b'Hello world!'
        s = k1.sign(m, alg=alg)
        k2 = k1 if k1.is_symmetric() else k1.as_public()
        assert k2.verify(s, m, alg=alg)

    def test_sign_and_verify_with_algorithm_from_key(
        self,
        kid: str,
        alg: JSONWebAlgorithm,
        jwks: JSONWebKeySet       
    ):
        k1 = jwks[kid].copy(alg=alg)
        m = b'Hello world!'
        s = k1.sign(m)
        k2 = k1 if k1.is_symmetric() else k1.as_public()
        assert k2.verify(s, m)

    def test_invalid_signature_does_not_validate(
        self,
        kid: str,
        alg: JSONWebAlgorithm,
        jwks: JSONWebKeySet
    ):
        k = jwks[kid]
        if not k.is_symmetric():
            k = k.as_public()
        assert not k.verify(b'something', b'Hello world!', alg=alg)

    def test_keyops_must_specify_keyop_sign_for_signing(
        self,
        kid: str,
        alg: JSONWebAlgorithm,
        jwks: JSONWebKeySet       
    ):
        k = jwks[kid].copy()
        k.root.key_ops = {'verify'} # type: ignore
        m = b'Hello world!'
        with pytest.raises(ForbiddenKeyOperation):
            k.sign(m, alg=alg)

    def test_keyops_must_specify_keyuse_sig_for_signing(
        self,
        kid: str,
        alg: JSONWebAlgorithm,
        jwks: JSONWebKeySet       
    ):
        k = jwks[kid].copy()
        k.root.use = 'enc' # type: ignore
        m = b'Hello world!'
        with pytest.raises(ForbiddenKeyUse):
            k.sign(m, alg=alg)

    def test_keyops_must_specify_keyop_verify_for_verification(
        self,
        kid: str,
        alg: JSONWebAlgorithm,
        jwks: JSONWebKeySet       
    ):
        k = jwks[kid].copy(key_ops={'sign'})
        with pytest.raises(ForbiddenKeyOperation):
            assert k.verify(b'', b'', alg=alg)

    def test_keyops_must_specify_keyuse_sig_for_verification(
        self,
        kid: str,
        alg: JSONWebAlgorithm,
        jwks: JSONWebKeySet       
    ):
        k = jwks[kid].copy()
        k.root.use = 'enc' # type: ignore
        with pytest.raises(ForbiddenKeyUse):
            k.verify(b'', b'',  alg=alg)