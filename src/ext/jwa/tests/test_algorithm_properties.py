import pytest
from cryptography.hazmat.primitives.asymmetric import padding

from aegisx.ext.jwa import JSONWebAlgorithm


@pytest.mark.parametrize("key_types,name,use,op,symmetric,padding,enc", [
    ({'oct'},       'HS256',          'sig', 'sign',    True,  None,             None),
    ({'oct'},       'HS384',          'sig', 'sign',    True,  None,             None),
    ({'oct'},       'HS512',          'sig', 'sign',    True,  None,             None),
    ({'RSA'},       'RS256',          'sig', 'sign',    False, padding.PKCS1v15, None),
    ({'RSA'},       'RS384',          'sig', 'sign',    False, padding.PKCS1v15, None),
    ({'RSA'},       'RS512',          'sig', 'sign',    False, padding.PKCS1v15, None),
    ({'RSA'},       'PS256',          'sig', 'sign',    False, padding.PSS,      None),
    ({'RSA'},       'PS384',          'sig', 'sign',    False, padding.PSS,      None),
    ({'RSA'},       'PS512',          'sig', 'sign',    False, padding.PSS,      None),
    ({'EC'},        'ES256',          'sig', 'sign',    False, None,             None),
    ({'EC'},        'ES384',          'sig', 'sign',    False, None,             None),
    ({'EC'},        'ES512',          'sig', 'sign',    False, None,             None),
    ({'EC'},        'ES256K',         'sig', 'sign',    False, None,             None),
    ({'EC'},        'BS256',          'sig', 'sign',    False, None,             None),
    ({'EC'},        'BS384',          'sig', 'sign',    False, None,             None),
    ({'EC'},        'BS512',          'sig', 'sign',    False, None,             None),
    ({'OKP'},       'EdDSA',          'sig', 'sign',    False, None,             None),
    ({'OKP'},       'Ed448',          'sig', 'sign',    False, None,             None),
    ({'OKP'},       'Ed25519',        'sig', 'sign',    False, None,             None),
    ({'OKP'},       'Sr25519',        'sig', 'sign',    False, None,             None),
    ({'AKP'},       'ML-DSA-44',      'sig', 'sign',    False, None,             None),
    ({'AKP'},       'ML-DSA-65',      'sig', 'sign',    False, None,             None),
    ({'AKP'},       'ML-DSA-87',      'sig', 'sign',    False, None,             None),
    ({'oct'},       'A128KW',         'enc', 'wrap',    True,  None,             None),
    ({'oct'},       'A192KW',         'enc', 'wrap',    True,  None,             None),
    ({'oct'},       'A256KW',         'enc', 'wrap',    True,  None,             None),
    ({'EC', 'OKP'}, 'ECDH-ES',        'enc', 'encrypt', True,  None,             None),
    ({'EC', 'OKP'}, 'ECDH-ES+A128KW', 'enc', 'wrap',    True,  None,             'A128KW'),
    ({'EC', 'OKP'}, 'ECDH-ES+A192KW', 'enc', 'wrap',    True,  None,             'A192KW'),
    ({'EC', 'OKP'}, 'ECDH-ES+A256KW', 'enc', 'wrap',    True,  None,             'A256KW'),
])
class TestAlgorithmProperties:

    def test_properties(
        self,
        key_types: set[str],
        name: str,
        use: str,
        op: str,
        symmetric: bool,
        padding: padding.AsymmetricPadding | None,
        enc: str | None | JSONWebAlgorithm
    ):
        alg = JSONWebAlgorithm.get(name)
        for kty in key_types:
            assert alg.can_use(kty)
        if use == 'sig':
            assert alg.can_sign()
        if op == 'sign':
            assert alg.allows_op('sign')
            assert alg.allows_op('verify')
        if use == 'enc' and op == 'wrap':
            assert alg.can_wrap()
            assert alg.allows_op('unwrapKey')
            assert alg.allows_op('wrapKey')
        if use == 'enc' and op == 'encrypt':
            assert alg.can_encrypt()
            assert alg.allows_op('encrypt')
            assert alg.allows_op('decrypt')
        if padding is not None:
            assert isinstance(alg.padding(), padding) # type: ignore
        if alg.is_key_agreement() and alg.enc is not None:
            assert isinstance(enc, str)
            enc = JSONWebAlgorithm.get(enc)
            assert enc == alg.enc


def test_unknown_algorithm_raises_valueerror():
    with pytest.raises(ValueError):
        JSONWebAlgorithm.get('foo')