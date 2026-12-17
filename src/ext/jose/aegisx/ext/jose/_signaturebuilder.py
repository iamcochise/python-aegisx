
import json
from typing import Any
from typing import Awaitable
from typing import Generic
from typing import Literal
from typing import Self
from typing import TypeVar

from libcanonical.types import Base64
from libcanonical.utils.encoding import b64encode

from aegisx.protocols import ISigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwt import JSONWebToken
from aegisx.ext.jwk.models import JSONWebKey
from .models import MultiSignature
from .models import Signature
from .models import SignatureFactory
from .types import JOSEMediaType
from .types import JWSHeaderParameters


T = TypeVar('T', default=bytes)


class SignatureBuilder(Generic[T]):
    _algorithm: JSONWebAlgorithm | None
    _detached: bool | None
    _jose_type: JOSEMediaType | None
    _payload: bytes | JSONWebToken | None
    _media_type: JOSEMediaType | None
    _serialization: Literal['compact', 'flattened', 'general'] | None
    _signer: ISigner[JSONWebKey] | None
    _using: JSONWebKey | None
    _unprotected: JWSHeaderParameters

    def __init__(
        self,
        factory: SignatureFactory | None = None
    ):
        self._algorithm = None
        self._detached = None
        self._encode = True
        self._factory = factory or SignatureFactory()
        self._jose_type = None
        self._media_type = None
        self._payload = None
        self._serialization = None
        self._signer = None
        self._using = None
        self._unprotected = {}

    def build(
        self,
        signer: ISigner[JSONWebKey],
        sync: bool | None = None
    ) -> bytes | Awaitable[bytes]:
        self._signer = signer
        self._validate()
        assert self._serialization
        assert isinstance(self._payload, bytes)
        sig = self._factory.new(
            key=signer.signing_key(),
            alg=self._algorithm,
            protected=dict(self.get_protected_parameters()),
            content_type=self._media_type,
            envelope_type=self._jose_type,
            unprotected=self._unprotected
        )
        p = self.encode_payload(self._payload)
        m = sig.signing_input(p)
        e = self.jws()
        return (
            self.sign_sync(e, sig, message=m)
            if sync is not False else
            self.sign_async(e, sig, message=m)
        )

    def encode_payload(self, payload: bytes):
        return b64encode(payload) if self._encode else payload

    def compact(self):
        self._serialization = 'compact'
        return self

    def detach(self):
        self._detached = True
        return self

    def disable_b64_encoding(self) -> Self:
        self._encode = False
        return self

    def flattened(self):
        self._serialization = 'flattened'
        return self

    def jws(self) -> MultiSignature:
        assert isinstance(self._payload, bytes)
        jws = MultiSignature.new({'payload': self.get_payload()})
        return jws\
            .with_headers(self.get_protected_parameters())\
            .with_serialization(self._serialization or 'compact')

    def general(self):
        self._serialization = 'general'
        return self

    def get_payload(self) -> bytes | None:
        if isinstance(self._payload, JSONWebToken):
            raise NotImplementedError
        return self._payload if not self._detached else None

    def get_protected_parameters(self) -> JWSHeaderParameters:
        params: JWSHeaderParameters = {}
        if self._media_type:
            params['cty'] = self._media_type
        if self._serialization in {'flattened', 'general'}:
            params['typ'] = JOSEMediaType.fromstring('jose+json')
        if not self._encode:
            params['b64'] = False
            crit = params.setdefault('crit', set())
            crit.add('b64')
        return params

    def serialize(self, jws: MultiSignature) -> bytes:
        match (self._serialization or 'compact'):
            case 'compact':
                t = jws.compact()
            case 'flattened':
                t = jws.flattened().encode('utf-8')
            case 'general':
                t = jws.general().encode('utf-8')
        return t

    def sign_sync(self, envelope: MultiSignature, sig: Signature, message: bytes) -> bytes:
        assert self._signer
        assert isinstance(self._payload, bytes)
        sig.signature = Base64(self._signer.sign(message, alg=self._algorithm))
        envelope.add_signature(sig)
        return self.serialize(envelope)

    async def sign_async(self, envelope: MultiSignature, sig: Signature, message: bytes) -> bytes:
        assert self._signer
        assert isinstance(self._payload, bytes)
        sig.signature = Base64(await self._signer.sign(message, alg=self._algorithm, sync=False))
        envelope.add_signature(sig)
        return self.serialize(envelope)

    def with_algorithm(self, alg: str | JSONWebAlgorithm | None):
        if isinstance(alg, str):
            alg = JSONWebAlgorithm.get(alg)
        self._algorithm = alg
        return self

    def unencoded(self) -> Self:
        self._encode = False
        return self

    def with_payload(
        self,
        payload: bytes | dict[str, Any] | JSONWebToken | None,
        media_type: str | None = None
    ):
        if isinstance(payload, bytes):
            media_type = 'octet-stream'
        if isinstance(payload, dict):
            payload = str.encode(json.dumps(payload), 'utf-8')
            media_type = media_type or 'jwt'
        self._payload = payload
        if media_type:
            self._media_type = JOSEMediaType.fromstring(media_type)
        return self

    def with_serialization(
        self,
        format: Literal['compact', 'flattened', 'general']
    ) -> Self:
        self._serialization = format
        return self

    def with_signer(
        self,
        signer: ISigner
    ) -> Self:
        self._signer = signer
        return self

    def with_unprotected(
        self,
        header: JWSHeaderParameters | None
    ) -> Self:
        self._unprotected.update(header or {})
        return self

    def _validate(self):
        if not self._payload:
            raise ValueError('No payload to sign was specified.')
        if isinstance(self._payload, JSONWebToken):
            if self._media_type is None:
                self._media_type = JOSEMediaType(self._payload.__typ__ or 'application/jwt')
            self._payload = str.encode(self._payload.dumps(), 'utf-8')
        else:
            if self._media_type is None:
                self._media_type = JOSEMediaType('application/octet-stream')

        # Default to compact serialization.
        if self._serialization is None:
            self._serialization = 'compact'

        # Figure out the JOSE object type.
        if self._media_type.find('jwt') == -1:
            self._jose_type = JOSEMediaType('application/jose')
            if self._serialization != 'compact':
                self._jose_type = JOSEMediaType('application/jose+json')

        if self._unprotected and self._serialization == 'compact':
            raise ValueError(
                'JWS Compact Serialization can not be used if unprotected '
                'header parameters are specified.'
            )