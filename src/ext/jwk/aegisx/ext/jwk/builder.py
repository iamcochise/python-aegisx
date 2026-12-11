import asyncio
import time
from typing import Any
from typing import Callable
from typing import ClassVar
from typing import Iterable
from typing import Literal

import pydantic
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as _generate_rsa
from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key as _generate_ec
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from libcanonical.types import Base64
from libcanonical.utils.encoding import b64encode_int
from libcanonical.utils.loader import import_symbol
from pydantic import TypeAdapter

from aegisx.core.random import RandomGenerator
from aegisx.types import EllipticCurve
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwa import HPKE
from aegisx.ext.jwk.types import RSAKeyLength
from aegisx.ext.jwk.types import KeyUseType
from aegisx.ext.jwk.types import KeyOperationType
from .models import JSONWebKey


_CURVE_ADAPTER = TypeAdapter(EllipticCurve)


class JSONWebKeyBuilder:
    _alg: str | None = None
    _crv: EllipticCurve = _CURVE_ADAPTER.validate_python('P-256')
    _kid: str | None = None
    _kty: Literal['EC', 'OKP', 'RSA', 'oct', 'AKP'] = '' # type: ignore
    _key_ops: set[KeyOperationType] | None = None
    _length: int | None = None
    _max_age: int | None = None
    _ss58_prefix: int = 42
    _use: KeyUseType | None = None
    random: ClassVar[RandomGenerator] = RandomGenerator()

    async def build(self) -> JSONWebKey:
        """Build the configured JSON Web Key asynchronously in a worker thread."""
        return await asyncio.to_thread(self.build_sync)

    def alg(self, alg: str | None):
        self._alg = self._alg or alg
        return self

    def build_sync(self) -> JSONWebKey:
        """Build and return the configured JSON Web Key synchronously."""
        match self._kty:
            case 'RSA':
                k = self._build_rsa()
            case 'EC' | 'OKP':
                k = self._build_ec()
            case 'oct':
                k = self._build_symmetric()
            case 'AKP':
                k = self._build_akp()
            case _:
                raise NotImplementedError(self._kty)
        if k.kid is None:
            k.root.kid = f"urn:ietf:params:oauth:jwk-thumbprint:sha256:{k.root.thumbprint('sha256')}"
        return k

    def crv(self, crv: str):
        """Set and validate the elliptic curve name."""
        try:
            self._crv = _CURVE_ADAPTER.validate_python(crv)
        except pydantic.ValidationError: # pragma: no cover
            raise ValueError(f'Unknown curve: {crv}')
        return self

    def defaults(self) -> dict[str, Any]:
        """Return the common JWK metadata claims based on the builder state."""
        iat = round(time.time())
        claims: dict[str, Any] = {
            'alg': self._alg,
            'key_ops': self._key_ops or set(),
            'kty': self._kty,
            'kid': self._kid,
            'use': self._use,
            'iat': iat,
            'nbf': iat
        }
        exp: int | None = None
        if self._max_age is not None:
            exp = iat + self._max_age
        return {**claims, 'exp': exp}

    def dilithium(self, alg: str):
        """Configure the builder to generate an ML-DSA (AKP) key."""
        self._kty = 'AKP'
        self._alg = alg
        self._use = 'sig'
        return self

    def kid(self, kid: str | None):
        """Set the key identifier (``kid``) claim."""
        self._kid = kid
        return self

    def max_age(self, seconds: int | None):
        """Set the key lifetime in seconds from creation."""
        self._max_age = seconds
        return self

    def ec(self, crv: str):
        """Configure the builder to generate an EC or OKP key for the given curve."""
        self._kty = 'EC'
        return self.crv(crv)

    def hpke(self, alg: str):
        """Configure the builder to generate an AKP key for the given algorithm."""
        hpke = JSONWebAlgorithm.get(alg)
        assert isinstance(hpke, HPKE)
        self._alg = alg
        if hpke.crv:
            self._crv = EllipticCurve.new(hpke.crv)
        self._kty = hpke.kty
        self._use = 'enc'
        return self

    def rsa(self, length: RSAKeyLength):
        """Configure the builder to generate an RSA key of the given bit length."""
        self._kty = 'RSA'
        self._length = length
        return self

    def symmetric(self, length: int):
        """Configure the builder to generate a symmetric (``oct``) key of ``length`` bytes."""
        self._kty = 'oct'
        self._length = length
        return self

    def use(self, use: KeyUseType | None):
        """Set the intended public key use (``'sig'`` or ``'enc'``)."""
        if self._use is None:
            self._use = use
        return self

    def with_key_ops(self, key_ops: Iterable[KeyOperationType] | None):
        """Set the allowed key operations (``key_ops``)."""
        self._key_ops = set(key_ops or set()) | (self._key_ops or set())
        return self

    def _build_ec(self) -> JSONWebKey:
        if str(self._crv) in {'X448', 'X25519', 'Ed448', 'Ed25519', 'Sr25519'}:
            return self._build_okp()
        assert self._crv.curve_class is not None
        k = _generate_ec(self._crv.curve_class())
        n = k.private_numbers()
        return JSONWebKey.model_validate({
            'crv': str(self._crv),
            'd': b64encode_int(n.private_value, encoder=str),
            'x': b64encode_int(n.public_numbers.x, encoder=str),
            'y': b64encode_int(n.public_numbers.y, encoder=str),
            **self.defaults()
        })

    def _build_okp(self):
        self._kty = 'OKP'
        if str(self._crv) in {'X448', 'X25519'}:
            self._alg = self._alg or 'ECDH-ES+A256KW'
            self._use = 'enc'
        if str(self._crv) in {'Ed448', 'Ed25519'}:
            self._alg = self._alg or 'EdDSA'
            self._use = 'sig'
        if str(self._crv) == 'Sr25519':
            self._alg = self._alg or 'EdDSA'
            self._use = 'sig'
        match str(self._crv):
            case 'X448':
                k = X448PrivateKey.generate()
                x, d = k.public_key().public_bytes_raw(), k.private_bytes_raw()
            case 'X25519':
                k = X25519PrivateKey.generate()
                x, d = k.public_key().public_bytes_raw(), k.private_bytes_raw()
            case 'Ed448':
                k = Ed448PrivateKey.generate()
                x, d = k.public_key().public_bytes_raw(), k.private_bytes_raw()
            case 'Ed25519':
                k = Ed25519PrivateKey.generate()
                x, d = k.public_key().public_bytes_raw(), k.private_bytes_raw()
            case 'Sr25519':
                # TODO: probably not that efficient.
                k = Ed25519PrivateKey.generate()
                _generate_sr: Callable[[bytes], tuple[bytes, bytes]] = import_symbol('sr25519.pair_from_seed')
                x, d = _generate_sr(k.private_bytes_raw())

                # Since Sr25519 is primarily used with blockchain (esp. Polkadot)
                # networks, also add the public address as the kid parameter.
                if not self._kid:
                    self._kid = import_symbol('scalecodec.ss58_encode')(x, ss58_format=self._ss58_prefix)
            case _:
                raise NotImplementedError
        return JSONWebKey.model_validate({
            'crv': str(self._crv),
            'x': Base64(x),
            'd': Base64(d),
            **self.defaults()
        })

    def _build_akp(self) -> JSONWebKey:
        assert self._alg is not None
        match self._alg:
            case 'ML-DSA-44':
                k = MLDSA44PrivateKey.generate()
            case 'ML-DSA-65':
                k = MLDSA65PrivateKey.generate()
            case 'ML-DSA-87':
                k = MLDSA87PrivateKey.generate()
            case 'HPKE-8-KE' | 'HPKE-9-KE' | 'HPKE-12-KE' | 'HPKE-8' | 'HPKE-9' | 'HPKE-12':
                k = MLKEM768PrivateKey.generate()
            case 'HPKE-10-KE' | 'HPKE-13-KE' | 'HPKE-10' | 'HPKE-13':
                k = MLKEM1024PrivateKey.generate()
            case _:
                raise NotImplementedError
        p = k.public_key()
        return JSONWebKey.model_validate({
            **self.defaults(),
            'pub': Base64(p.public_bytes_raw()),
            'priv': Base64(k.private_bytes_raw())
        })

    def _build_rsa(self) -> JSONWebKey:
        if self._length is None: # pragma: no cover
            n = self.__class__.__name__
            raise ValueError(f"Specify the length of the RSA key with {n}.rsa()")
        k = _generate_rsa(public_exponent=65537, key_size=self._length)
        p = k.private_numbers()
        return JSONWebKey.model_validate({
            'e': p.public_numbers.e,
            'n': p.public_numbers.n,
            'd': p.d,
            'p': p.p,
            'q': p.q,
            'dp': p.dmp1,
            'dq': p.dmq1,
            'qi': p.iqmp,
            **self.defaults()
        })

    def _build_symmetric(self) -> JSONWebKey:
        self._length = self._length or 32
        return JSONWebKey.model_validate({
            'k': Base64(self.random.token_bytes(self._length, True)),
            **self.defaults()
        })