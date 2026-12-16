import functools
from typing import Any
from typing import Callable
from typing import ClassVar
from typing import Literal
from typing import Self
from typing import TypeVar
from typing import ParamSpec
from typing import Union
from types import UnionType

import pydantic

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.utils import KeyParser
from aegisx.ext.jwk.types import ForbiddenKeyOperation
from aegisx.ext.jwk.types import ForbiddenKeyUse
from aegisx.ext.jwk.types import KeyOperationType
from aegisx.ext.jwk.types import ThumbprintHashAlgorithm
from .dilithiumpublickey import DilithiumPublicKey
from .dilithiumprivatekey import DilithiumPrivateKey
from .edwardscurveprivatekey import EdwardsCurvePrivateKey
from .edwardscurvepublickey import EdwardsCurvePublicKey
from .ellipticcurveprivatekey import EllipticCurvePrivateKey
from .ellipticcurvepublickey import EllipticCurvePublicKey
from .kyberprivatekey import KyberPrivateKey
from .kyberpublickey import KyberPublicKey
from .rsaprivatekey import RSAPrivateKey
from .rsapublickey import RSAPublicKey
from .symmetricencryptionkey import SymmetricEncryptionKey
from .symmetricsigningkey import SymmetricSigningKey


T = TypeVar('T')
P = ParamSpec('P')


class JSONWebKey(
    pydantic.RootModel[
        Union[
            RSAPrivateKey,
            RSAPublicKey,
            EllipticCurvePrivateKey,
            EllipticCurvePublicKey,
            EdwardsCurvePrivateKey,
            EdwardsCurvePublicKey,
            SymmetricSigningKey,
            SymmetricEncryptionKey,
            DilithiumPrivateKey,
            DilithiumPublicKey,
            KyberPrivateKey,
            KyberPublicKey,
        ]
    ]
):
    """The :class:`~aegisx.ext.jwk.models.JSONWebKey` object is the central
    entity in the :mod:`aegisx.ext.jwk` package. It represents a set of valid
    claims composing a JSON Web Key (JWK).
    """
    __module__: str = 'aegisx.ext.jwk'
    __parser__: ClassVar[KeyParser] = KeyParser()
    RSA: ClassVar[UnionType] = RSAPrivateKey | RSAPublicKey
    EC : ClassVar[UnionType] = EllipticCurvePrivateKey | EllipticCurvePublicKey
    OKP: ClassVar[UnionType] = EdwardsCurvePrivateKey | EdwardsCurvePublicKey
    AKP: ClassVar[UnionType] = DilithiumPrivateKey | DilithiumPublicKey
    OCT: ClassVar[UnionType] = SymmetricSigningKey | SymmetricEncryptionKey
    supported_key_types: ClassVar[set[str]] = {'AKP', 'EC', 'OKP', 'RSA', 'oct'}

    @property
    def alg(self):
        """Return the ``alg`` (algorithm) claim of the JWK."""
        return self.root.alg

    @property
    def crv(self):
        """The ``crv`` (curve) claim if present, otherwise ``None``."""
        return getattr(self.root, 'crv', None)

    @property
    def email(self):
        """The e-mail address specified by the alternative names or the subject
        of the "x5c" certificate, if present.

        If the Subject Alternative Name (SAN) extension is present return the
        first RFC 822 name. If an e-mail address is present in both the SAN
        and the subject, then the SAN has preference.

        .. warning::

            The e-mail adress must not be trusted unless the :attr:`x5c` certificate
            chain resolves to a trust anchor.
        """
        return self.x5c[0].email if self.x5c else None

    @property
    def key_ops(self):
        """The ``key_ops`` (key operations) claim of the JWK."""
        return self.root.key_ops

    @property
    def kid(self):
        """The ``kid`` (key ID) claim of the JWK."""
        return self.root.kid

    @property
    def kty(self):
        """The ``kty`` (key type) claim of the JWK."""
        return self.root.kty

    @property
    def length(self):
        """The length of the key in bytes."""
        return self.root.length()

    @property
    def use(self):
        """The ``use`` (public key use) claim of the JWK."""
        return self.root.use

    @property
    def x5u(self):
        """The ``x5u`` (X.509 certificate URL) claim of the JWK."""
        return self.root.x5u

    @property
    def x5c(self):
        """The ``x5c`` (X.509 certificate chain) claim of the JWK.

        .. warning::

            The :class:`JSONWebKey` object that has a non-empty list
            in the :attr:`x5c` attribute has only validated that the
            items are valid certificates and that the leaf certificate
            (the first item) matches the public key of the JWK.
        """
        return self.root.x5c

    @property
    def x5t(self):
        """The ``x5t`` (X.509 certificate SHA-1 thumbprint) claim of the JWK."""
        return self.root.x5t

    @property
    def x5t_sha256(self):
        """The ``x5t#S256`` (X.509 certificate SHA-256 thumbprint) claim of the JWK."""
        return self.root.x5t_s256

    @staticmethod
    def requires(
        *,
        op: KeyOperationType | None = None,
        use: Literal['sig', 'enc'] | None = None
    ) -> Callable[[Callable[P, T]], Callable[P, T]]:
        def decorator_factory(func: Callable[..., Any]) -> Callable[..., Any]:
            @functools.wraps(func)
            def f(self: 'JSONWebKey', *args: Any, **kwargs: Any) -> Any:
                if use is not None and self.use and use != self.use:
                    raise ForbiddenKeyUse(
                        f'Key does not allow "{op}" operations.'
                    )
                if op is not None and self.key_ops and op not in self.key_ops:
                    raise ForbiddenKeyOperation(
                        f'Key does not allow the "{op}" operation.'
                    )
                return func(self, *args, **kwargs)
            f.__doc__ = func.__doc__
            return f
        return decorator_factory

    @classmethod
    def model_validate(cls, obj: dict[str, Any], **kwargs: Any):
        pem = obj.pop('pem', None)
        key = obj.pop('key', None)
        if pem is not None:
            obj.update(cls.__parser__.parse(pem) or {})
        if key is not None:
            # The "kty" value may be None if only a key instance is provided.
            obj.update(cls.__parser__.parse(key) or {})
        kty: Literal['AKP', 'EC', 'OKP', 'RSA', 'oct'] | None = obj.get('kty')
        match kty:
            case 'AKP':
                adapter = pydantic.TypeAdapter(DilithiumPrivateKey | DilithiumPublicKey | KyberPrivateKey | KyberPublicKey)
            case 'EC':
                adapter = pydantic.TypeAdapter(EllipticCurvePrivateKey | EllipticCurvePublicKey)
            case 'OKP':
                adapter = pydantic.TypeAdapter(EdwardsCurvePrivateKey | EdwardsCurvePublicKey)
            case 'RSA':
                adapter = pydantic.TypeAdapter(RSAPrivateKey | RSAPublicKey)
            case 'oct':
                adapter = pydantic.TypeAdapter(SymmetricEncryptionKey | SymmetricSigningKey)
            case None: # pragma: no cover
                raise ValueError(f'The "kty" parameter is required.')
        return cls(root=adapter.validate_python(obj, **kwargs))

    @classmethod
    def parse(
        cls,
        k: bytes | str | dict[str, Any] | Self,
        parser: KeyParser | None = None,
        alg: str | None = None
    ) -> Self:
        """Parses the input value `k` to a :class:`JSONWebKey` instance."""
        parser = parser or cls.__parser__
        if isinstance(k, bytes):
            k = bytes.decode(k, 'utf-8')
        if isinstance(k, str) and str.startswith(k := k.strip(), '{'):
            k = cls.model_validate_json(k, by_alias=True)
        elif isinstance(k, str) and (p := parser.parse(k)) is not None:
            k = p
        if isinstance(k, dict):
            k = cls.model_validate({'alg': alg, **k}, by_alias=True)
        assert isinstance(k, cls), repr(k)
        return k

    def model_post_init(self, context: Any):
        if self.alg:
            self.alg.update_key(self)

    def as_public(self):
        """Return a :class:`JSONWebKey` instance representing the public
        key. Raises :exc:`NotImplementedError` if the key type is not
        asymmetric.
        """
        return JSONWebKey(root=self.root.as_public()) # type: ignore

    def can_decrypt(self) -> bool:
        """Return ``True`` if the key is permitted for content decryption."""
        return all([
            (self.alg and self.alg.can_encrypt()) or True,
            self.root.use == 'enc' or self.root.use is None,
            (self.root.key_ops and bool(self.root.key_ops & {'decrypt'})) or not self.key_ops
        ])

    def can_encrypt(self) -> bool:
        """Return ``True`` if the key is permitted for content encryption."""
        return all([
            (self.alg and self.alg.can_encrypt()) or True,
            self.root.use == 'enc' or self.root.use is None,
            (self.root.key_ops and bool(self.root.key_ops & {'encrypt'})) or not self.key_ops
        ])

    def can_sign(self) -> bool:
        """Return ``True`` if the key is permitted for signing."""
        return all([
            (self.alg and self.alg.can_sign()) or True,
            self.root.use == 'sig' or self.root.use is None,
            (self.root.key_ops and bool(self.root.key_ops & {'sign'})) or not self.key_ops
        ])

    def can_unwrap(self) -> bool:
        """Return ``True`` if the key is permitted for key unwrapping."""
        return all([
            (self.alg and self.alg.can_wrap()) or True,
            self.root.use == 'enc' or self.root.use is None,
            (self.root.key_ops and bool(self.root.key_ops & {'unwrapKey'})) or not self.key_ops
        ])

    def can_wrap(self) -> bool:
        """Return ``True`` if the key is permitted for key wrapping."""
        return not self.can_unwrap()

    def copy(self, **kwargs: Any):
        return self.model_validate({
            **self.model_dump(by_alias=True),
            **kwargs
        })

    def dump(self):
        """Dump the :class:`JSONWebKey` to a dictionary."""
        return self.model_dump(
            by_alias=True,
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )

    def dumps(self, indent: int | None = None):
        """Serialize the :class:`JSONWebKey` to a JSON string, omitting ``None``
        fields and the model defaults.
        """
        return self.model_dump_json(
            indent=indent,
            by_alias=True,
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )

    def is_elliptic_curve(self):
        """Return ``True`` if the key type is ``'EC'`` or ``'OKP'``."""
        return self.root.kty == 'EC'

    def is_symmetric(self):
        """Return ``True`` if the key type is ``'oct'``."""
        return self.root.kty == 'oct'

    def is_private(self) -> bool:
        """Return ``True`` if the key is a private key from an
        asymmetric keypair.
        """
        return self.root.is_private()

    def is_public(self) -> bool:
        """Return ``True`` if the key is a public key from an
        asymmetric keypair.
        """
        return self.root.is_public()

    def is_qualified(self) -> bool:
        """Return ``True`` if the :attr:`alg` and :attr:`key_ops` claims are specified."""
        return bool(self.root.alg and self.root.key_ops)

    def pem(self) -> bytes:
        """Return a byte-sequence holding the key in the PEM (PKCS #8) format,
        if applicable, otherwise raise :exc:`NotImplementedError`.
        """
        return self.root.pem()

    def private_key(self):
        return self.root.private_key()

    def raw(self) -> bytes:
        """Return a byte-sequence containing the raw private bytes. Available
        for ``oct`` JSON Web Keys only.
        """
        return self.root.raw()

    @requires(op='sign', use='sig')
    def sign(
        self,
        message: bytes,
        *,
        alg: JSONWebAlgorithm | None = None
    ) -> bytes:
        """Create a signature using the given algorithm `alg`. If `alg` is ``None``,
        the algorithm specified by the :attr:`alg` claim is used, or a :exc:`ValueError`
        is raised if the :class:`JSONWebKey` did not specify the `alg` claim.

        If :attr:`use` or :attr:`key_ops` are set, then they must allow signing
        operations (values ``sig`` and ``sign`` respectively). A :exc:`ValueError`
        is raised otherwise.
        """
        alg = self.__get_alg(alg)
        alg.validate_op(self, 'sign')
        return self.root.sign(message, alg=alg)

    def thumbprint(
        self,
        using: ThumbprintHashAlgorithm = 'sha256'
    ) -> str:
        """Return the :rfc:`7638` JWK thumbprint of the key as a string."""
        return self.root.thumbprint(using=using)

    @requires(op='verify', use='sig')
    def verify(
        self,
        signature: bytes,
        message: bytes,
        *,
        alg: JSONWebAlgorithm | None = None
    ):
        """Verify signature `signature` using the given algorithm `alg`. If `alg`
        is ``None``, the algorithm specified by the :attr:`alg` claim is used, or
        a :exc:`ValueError` is raised if the :class:`JSONWebKey` did not specify
        the `alg` claim.

        If :attr:`use` or :attr:`key_ops` are set, then they must allow verify
        operations (values ``sig`` and ``verify`` respectively). A :exc:`ValueError`
        is raised otherwise.
        """
        alg = self.__get_alg(alg)
        alg.validate_op(self, op='verify')
        return self.root.verify(alg.preprocess_signature(signature), message, alg=alg)

    def __get_alg(self, alg: JSONWebAlgorithm | None):
        if not (alg := alg or self.alg):
            raise ValueError(
                f'Neither the JWK specified a signature algorithm or the '
                '``alg`` parameter was used to provide one.'
            )
        assert isinstance(alg, JSONWebAlgorithm)
        return alg

    def __hash__(self):
        return hash(self.thumbprint('sha256'))

    def __repr__(self):
        return f'JSONWebKey(kty={repr(self.root.kty)}, alg={repr(self.alg)}, thumbprint={repr(self.root.thumbprint())})'