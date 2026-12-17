import pydantic
import pytest

from aegisx.ext.jwk.models import JSONWebKey
from aegisx.ext.jwk.models import JSONWebKeySet
from aegisx.ext.jwk.types import ForbiddenKeyOperation
from aegisx.ext.jwk.types import ForbiddenKeyUse


@pytest.mark.parametrize(
    "alg,sign,encrypt,unwrap,symmetric,elliptic,private,use", [
    ('HS256',              True,  False, False, True,  False, True, 'sig'),
    ('HS384',              True,  False, False, True,  False, True, 'sig'),
    ('HS512',              True,  False, False, True,  False, True, 'sig'),
    ('RS256',              True,  False, False, False, False, True, 'sig'),
    ('RS384',              True,  False, False, False, False, True, 'sig'),
    ('RS512',              True,  False, False, False, False, True, 'sig'),
    ('PS256',              True,  False, False, False, False, True, 'sig'),
    ('PS384',              True,  False, False, False, False, True, 'sig'),
    ('PS512',              True,  False, False, False, False, True, 'sig'),
    ('ES256',              True,  False, False, False, True,  True, 'sig'),
    ('ES384',              True,  False, False, False, True,  True, 'sig'),
    ('ES512',              True,  False, False, False, True,  True, 'sig'),
    ('BS256',              True,  False, False, False, True,  True, 'sig'),
    ('BS384',              True,  False, False, False, True,  True, 'sig'),
    ('BS512',              True,  False, False, False, True,  True, 'sig'),
    ('ES256K',             True,  False, False, False, True,  True, 'sig'),
    ('Ed25519',            True,  False, False, False, False, True, 'sig'),
    ('Sr25519',            True,  False, False, False, False, True, 'sig'),
    ('Ed448',              True,  False, False, False, False, True, 'sig'),
    ('ML-DSA-44',          True,  False, False, False, False, True, 'sig'),
    ('ML-DSA-65',          True,  False, False, False, False, True, 'sig'),
    ('ML-DSA-87',          True,  False, False, False, False, True, 'sig'),
    # Key Encryption Keys (KEK).
    ('A128KW',             False, False, True,  True,  False, True, 'enc'),
    ('A192KW',             False, False, True,  True,  False, True, 'enc'),
    ('A256KW',             False, False, True,  True,  False, True, 'enc'),
    ('A128GCMKW',          False, False, True,  True,  False, True, 'enc'),
    ('A192GCMKW',          False, False, True,  True,  False, True, 'enc'),
    ('A256GCMKW',          False, False, True,  True,  False, True, 'enc'),
    ('RSA1_5',             False, False, True,  False, False, True, 'enc'),
    ('RSA-OAEP',           False, False, True,  False, False, True, 'enc'),
    ('RSA-OAEP-256',       False, False, True,  False, False, True, 'enc'),
    ('RSA-OAEP-384',       False, False, True,  False, False, True, 'enc'),
    ('ECDH-ES',            False, True,  False, False, True,  True, 'enc'),
    ('ECDH-ES+A128KW',     False, False, True,  False, True,  True, 'enc'),
    ('ECDH-ES+A192KW',     False, False, True,  False, True,  True, 'enc'),
    ('ECDH-ES+A256KW',     False, False, True,  False, True,  True, 'enc'),
    ('HPKE-0',             False, True,  False, False, True,  True, 'enc'),
    ('HPKE-1',             False, True,  False, False, True,  True, 'enc'),
    ('HPKE-2',             False, True,  False, False, True,  True, 'enc'),
    ('HPKE-3',             False, True,  False, False, False, True, 'enc'),
    ('HPKE-9',             False, True,  False, False, False, True, 'enc'),
    ('HPKE-10',            False, True,  False, False, False, True, 'enc'),
    ('HPKE-12',            False, True,  False, False, False, True, 'enc'),
    ('HPKE-13',            False, True,  False, False, False, True, 'enc'),
    ('HPKE-9-KE',          False, False, True,  False, False, True, 'enc'),
    ('HPKE-10-KE',         False, False, True,  False, False, True, 'enc'),
    ('HPKE-12-KE',         False, False, True,  False, False, True, 'enc'),
    ('HPKE-13-KE',         False, False, True,  False, False, True, 'enc'),
    ('PBES2-HS256+A128KW', False, False, True,  True,  False, True, 'enc'),
    ('PBES2-HS384+A192KW', False, False, True,  True,  False, True, 'enc'),
    ('PBES2-HS512+A256KW', False, False, True,  True,  False, True, 'enc'),
    # Content Encryption Keys (CEK)
    ('A128GCM',            False, True,  False,  True,  False, True, 'enc'),
    ('A192GCM',            False, True,  False,  True,  False, True, 'enc'),
    ('A256GCM',            False, True,  False,  True,  False, True, 'enc'),
])
class TestKeyConstraints:

    def test_key_constraints(
        self,
        jwks: JSONWebKeySet,
        alg: str,
        sign: bool,
        encrypt: bool,
        unwrap: bool,
        symmetric: bool,
        elliptic: bool,
        private: bool,
        use: str
    ):
        pytest.skip()
        k = jwks[alg]
        assert str(k.alg) == alg
        assert k.can_sign() == sign
        assert k.can_decrypt() == encrypt
        assert k.can_unwrap() == unwrap
        assert k.is_symmetric() == symmetric
        assert k.is_elliptic_curve() == elliptic
        assert k.is_private() == private
        assert k.is_public() == (not private)
        assert k.use == use
        if not k.is_symmetric():
            p = k.as_public()
            assert not p.is_private()
            assert p.is_public()
            if sign:
                assert p.can_sign() != sign
            if encrypt:
                assert p.can_encrypt()
                assert not p.can_decrypt()
            if unwrap:
                assert not p.can_unwrap()
                assert p.can_wrap()
        else:
            assert not k.is_public()
            if encrypt:
                assert k.can_decrypt()

    def test_public_key_can_not_sign_keyops(
        self,
        jwks: JSONWebKeySet,
        alg: str,
        sign: bool,
        encrypt: bool,
        unwrap: bool,
        symmetric: bool,
        elliptic: bool,
        private: bool,
        use: str
    ):
        if not sign or symmetric:
            pytest.skip()
        k = jwks[alg]
        p = k.as_public()
        p.root.use = None
        with pytest.raises(ForbiddenKeyOperation):
            p.sign(b'Hello world!')

    def test_public_key_can_not_sign_use(
        self,
        jwks: JSONWebKeySet,
        alg: str,
        sign: bool,
        encrypt: bool,
        unwrap: bool,
        symmetric: bool,
        elliptic: bool,
        private: bool,
        use: str
    ):
        if not sign or symmetric:
            pytest.skip()
        k = jwks[alg]
        assert k.use == 'sig'
        p = k.as_public()
        p.root.use = 'enc' # type: ignore
        with pytest.raises(ForbiddenKeyUse):
            p.sign(b'Hello world!')

    def test_private_key_can_not_verify(
        self,
        jwks: JSONWebKeySet,
        alg: str,
        sign: bool,
        encrypt: bool,
        unwrap: bool,
        symmetric: bool,
        elliptic: bool,
        private: bool,
        use: str
    ):
        if not sign or symmetric:
            pytest.skip()
        k = jwks[alg].copy()
        with pytest.raises(ForbiddenKeyOperation):
            k.verify(b'', b'Hello world!')

    def test_use_must_be_sig(
        self,
        jwks: JSONWebKeySet,
        alg: str,
        sign: bool,
        encrypt: bool,
        unwrap: bool,
        symmetric: bool,
        elliptic: bool,
        private: bool,
        use: str
    ):
        if not sign:
            pytest.skip()
        k = jwks[alg]
        with pytest.raises(pydantic.ValidationError):
            JSONWebKey.model_validate({
                **k.model_dump(),
                'use': 'enc'
            })


    def test_use_must_be_enc(
        self,
        jwks: JSONWebKeySet,
        alg: str,
        sign: bool,
        encrypt: bool,
        unwrap: bool,
        symmetric: bool,
        elliptic: bool,
        private: bool,
        use: str
    ):
        if not encrypt and not unwrap:
            pytest.skip()
        k = jwks[alg]
        with pytest.raises(pydantic.ValidationError):
            JSONWebKey.model_validate({
                **k.model_dump(),
                'use': 'sig'
            })