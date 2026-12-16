import pytest

from aegisx.x509.utils import create_certificate
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import CertificateSigner
from aegisx.ext.jwk.models import JSONWebKeySet
from aegisx.ext.jwk.models import JSONWebKey


ALGORITHMS = [
    'RS256',
    'RS384',
    'RS512',
    'PS256',
    'PS384',
    'PS512',
    'Ed448',
    'Ed25519',
    'ES256',
    'ES384',
    'ES512',
    'BS256',
    'BS384',
    'BS512',
    'ES256K',
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
]


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_sign_x509_certificate(alg: str, jwks: JSONWebKeySet):
    root = jwks[alg]
    _, issuer = create_certificate(
        'issuer',
        k=root.private_key(), # type: ignore
        signing_algorithm=root.alg
    )
    s = CertificateSigner(root)
    k, c = create_certificate('leaf', sign=False, issuer=issuer)
    c = s.sign(c)
    assert c.public_key() == k.public_key()

    # Assume that if this call returns succesfully, the proper ASN.1
    # structure was created.
    c.verify_directly_issued_by(issuer)




@pytest.mark.asyncio
@pytest.mark.parametrize("alg", ALGORITHMS)
async def test_sign_x509_certificate_async(alg: str, jwks: JSONWebKeySet):
    root = jwks[alg]
    _, issuer = create_certificate(
        'issuer',
        k=root.private_key(), # type: ignore
        signing_algorithm=root.alg
    )
    s = CertificateSigner(root)
    k, c = create_certificate('leaf', sign=False, issuer=issuer)
    c = await s.sign(c, sync=False, alg=None)
    assert c.public_key() == k.public_key()

    # Assume that if this call returns succesfully, the proper ASN.1
    # structure was created.
    c.verify_directly_issued_by(issuer)


def test_alg_can_not_be_none_if_not_set_on_key(jwks: JSONWebKeySet):
    k = JSONWebKey.model_validate({
        **jwks['ES256'].model_dump(by_alias=True),
        'alg': None
    })
    assert k.alg is None
    s = CertificateSigner(k)
    _, c = create_certificate('leaf', sign=False)
    with pytest.raises(ValueError):
        s.sign(c)


def test_alg_must_be_compatible(jwks: JSONWebKeySet):
    k = JSONWebKey.model_validate({
        **jwks['ES256'].model_dump(by_alias=True),
        'alg': None
    })
    assert k.alg is None
    s = CertificateSigner(k)
    _, c = create_certificate('leaf', sign=False)
    with pytest.raises(ValueError):
        s.sign(c, alg=JSONWebAlgorithm.get('RS256'))
