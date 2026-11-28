from typing import overload
from typing import Any
from typing import Literal
from typing import TypeVar
from typing import Union

import pydantic
from libcanonical.types import AwaitableBytes
from aegisx.core.crypto import Algorithm
from aegisx.types import EllipticCurve

from aegisx.ext.jose.types import EncryptionResult
from aegisx.ext.jose.types import JSONWebAlgorithm
from aegisx.ext.jose.types import JOSEHeaderDict
from aegisx.ext.jose.types import ThumbprintHashAlgorithm
from ._edwardscurveprivatejwk import EdwardsCurvePrivateJWK
from ._edwardscurvepublicjwk import EdwardsCurvePublicJWK
from ._ellipticcurveprivatejwk import EllipticCurvePrivateJWK
from ._ellipticcurvepublicjwk import EllipticCurvePublicJWK
from ._jsonwebkeysr25519private import JSONWebKeySR25519Private
from ._jsonwebkeysr25519public import JSONWebKeySR25519Public
from ._rsaprivatejwk import RSAPrivateJWK
from ._rsapublicjwk import RSAPublicJWK
from ._symmetricencryptionjwk import SymmetricEncryptionJWK
from ._symmetricsigningkey import SymmetricSigningKey


__all__: list[str] = [
    'JSONWebKey'
]

R = TypeVar('R')

JSONWebKeyType = Union[
    EdwardsCurvePrivateJWK,
    EllipticCurvePrivateJWK,
    RSAPrivateJWK,
    JSONWebKeySR25519Private,
    EdwardsCurvePublicJWK,
    EllipticCurvePublicJWK,
    RSAPublicJWK,
    JSONWebKeySR25519Public,
    SymmetricEncryptionJWK,
    SymmetricSigningKey
]

PUBLIC_KEY_TYPES = (
    #JSONWebKeySR25519Public,
    RSAPublicJWK,
    EdwardsCurvePublicJWK,
    EllipticCurvePublicJWK
)


class JSONWebKey(pydantic.RootModel[JSONWebKeyType]):

    @property
    def alg(self): # pragma: no cover
        return self.root.alg

    @property
    def crv(self): # pragma: no cover
        return self.root.crv

    @property
    def exp(self):
        return self.root.exp

    @property
    def kid(self) -> str | None: # pragma: no cover
        return self.root.kid

    @property
    def key_ops(self): # pragma: no cover
        return self.root.key_ops

    @property
    def kty(self): # pragma: no cover
        return self.root.kty

    @property
    def nbf(self):
        return self.root.nbf

    @property
    def private_key(self):
        return self.root.private_key

    @property
    def public(self) -> Union['JSONWebKey', None]: # pragma: no cover
        key = None
        if self.is_asymmetric():
            key = JSONWebKey(root=self.root.public)
        return key

    @property
    def public_bytes(self):
        assert isinstance(self.root, PUBLIC_KEY_TYPES)
        return self.root.public_bytes

    @property
    def public_key(self):
        assert isinstance(self.root, PUBLIC_KEY_TYPES)
        return self.root.public_key

    @property
    def use(self): # pragma: no cover
        return self.root.use

    @property
    def x5t(self):
        return self.root.x5t

    @property
    def x5t_s256(self):
        return self.root.x5t_s256

    @overload
    @classmethod
    def generate(cls, kty: Literal['EC', 'OKP'], crv: str, **kwargs: Any) -> 'JSONWebKey':
        ...

    @overload
    @classmethod
    def generate(cls, alg: str, **kwargs: Any) -> 'JSONWebKey':
        ...

    @overload
    @classmethod
    def generate(cls, kty: Literal['RSA'], **kwargs: Any) -> 'JSONWebKey':
        ...

    @classmethod
    def generate(  # type: ignore
        cls,
        kty: Literal['RSA', 'EC', 'OKP', 'oct'] | None = None,
        alg: Algorithm | str | None = None,
        crv: EllipticCurve | str | None = None,
        **kwargs: Any
    ):
        if crv is not None and isinstance(crv, str):
            crv = EllipticCurve.new(crv)
        if alg is not None and isinstance(alg, str):
            alg = Algorithm.model_validate(alg)
            if alg.name is None:
                raise ValueError('The provided algorithm must be a named algorithm.')
            kty = kty or alg.kty
        if crv is not None:
            # TODO: The assumption that kty=OKP if curve_class is None
            # might not always be True.
            match bool(crv.curve_class):
                case True:
                    kty = 'EC'
                case False:
                    kty = 'OKP'
            kwargs['crv'] = crv
        if kty is None:
            raise TypeError('The "kty" parameter can not be None.')
        match kty:
            case 'EC':
                root = EllipticCurvePrivateJWK.generate(alg=alg, **kwargs)
            case 'oct':
                root = SymmetricEncryptionJWK.generate(alg=alg, **kwargs)
            case 'OKP':
                root = EdwardsCurvePrivateJWK.generate(alg=alg, **kwargs)
            case 'RSA':
                root = RSAPrivateJWK.generate(alg=alg, **kwargs)
        return cls.model_validate(root.model_dump())

    def __init__(self, **kwargs: Any):
        # Only here to suppress type warnings.
        super().__init__(**kwargs) # type: ignore

    def add_to_header(
        self,
        header: JOSEHeaderDict,
        include: bool = False
    ) -> None:
        """Updates a mapping of JOSE Header claims with the claims from the
        :class:~`JSONWebKey`.
        """
        if include and self.public:
            header['jwk'] = self.public.model_dump(
                mode='json',
                exclude_defaults=True,
                exclude_none=True,
                exclude_unset=True
            )
        header.update(
            self.root.model_dump(  # type: ignore
                mode='json',
                include={'kid', 'x5t', 'x5t_sha256', 'x5c', 'x5u', 'jku'},
                exclude_defaults=True,
                exclude_none=True,
                exclude_unset=True
            )
        )

    def can_verify(self, alg: JSONWebAlgorithm | None):
        """Return a boolean indicating if the key can verify a signature
        with the specified parameters.
        """
        return all([
            self.use in {None, 'sig'},
            not self.key_ops or ('verify' in self.key_ops),
            alg is None or self.root.supports_algorithm(alg)
        ])

    def encryption_key(self) -> Any:
        return self.root.encryption_key()

    def json(self): # type: ignore
        return self.model_dump_json( # pragma: no cover
            exclude_defaults=True
        )

    def decrypt(self, result: EncryptionResult):
        return self.root.decrypt(result)

    def derive(
        self,
        alg: Algorithm,
        enc: Algorithm,
        apu: bytes = b'',
        apv: bytes = b'',
        epk: Union['JSONWebKey', None] = None
    ) -> tuple['JSONWebKey', 'JSONWebKey']:
        shared, epk = self.root.derive(alg, enc, apu, apv, epk=epk)
        return (
            JSONWebKey(root=shared),
            JSONWebKey(root=epk),
        )

    def encrypt(
        self,
        pt: bytes,
        aad: bytes | None = None,
        alg: Algorithm | None = None
    ) -> EncryptionResult:
        alg = alg or self.alg
        if alg is None:
            raise TypeError('The "alg" parameter must not be None.')
        return self.root.encrypt(pt, aad, alg=alg)

    def epk(self) -> tuple['JSONWebKey', 'JSONWebKey']:
        """Create an ephemeral keypair to use in a key exchange."""
        private, epk = self.root.epk()
        return JSONWebKey(root=private), JSONWebKey(root=epk)

    def is_asymmetric(self): # pragma: no cover
        return self.root.is_asymmetric()

    def is_public(self): # pragma: no cover
        return type(self.root) in (
            EdwardsCurvePublicJWK,
            EllipticCurvePublicJWK,
            RSAPrivateJWK,
            JSONWebKeySR25519Public,
        )

    def sign(
        self,
        message: bytes,
        *,
        alg: Algorithm | str | None = None,
        sync: bool = False
    ) -> AwaitableBytes:
        alg = alg or self.alg
        if isinstance(alg, str):
            alg = Algorithm.model_validate(alg)
        if alg is None:
            raise TypeError('The "alg" parameter must not be None.')
        return self.root.sign(message, alg=alg) # type: ignore

    def thumbprint(self, using: ThumbprintHashAlgorithm):
        return self.root.thumbprint(using=using)

    def verify(
        self,
        signature: bytes,
        message: bytes,
        alg: Algorithm | str | None = None,
    ):
        alg = alg or self.alg
        if isinstance(alg, str):
            alg = Algorithm.model_validate(alg)
        if alg is None:
            raise TypeError('The "alg" parameter must not be None.')
        return self.root.verify(signature, message, alg=alg)

    def __str__(self):
        return self.root.model_dump_json(
            by_alias=True,
            exclude_defaults=True,
            exclude_none=True
        )

    def __bytes__(self):
        return bytes(self.root)

    def __hash__(self):
        return hash(self.thumbprint('sha256'))

    def __eq__(self, other: Any):
        if not isinstance(other, JSONWebKey):
            return NotImplemented
        return self.thumbprint('sha256') == other.thumbprint('sha256')

    def __repr__(self):
        return f'<JSONWebKey: {{"kty": "{self.kty}", "alg": "{self.alg}", "crv": {self.crv}, "use": "{self.use}", "thumbprint": "{self.thumbprint('sha256')}"}}>'


# TODO: ugly
EncryptionResult.model_rebuild()