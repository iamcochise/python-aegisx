
import json
from typing import Any
from typing import Awaitable
from typing import Literal
from typing import Self

from libcanonical.types import Base64

from aegisx.protocols import ISigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwk import JSONWebKeySigner
from aegisx.ext.jwt import JSONWebToken
from .models import MultiSignature
from .models import Signature
from .types import JOSEMediaType
from ._signaturefactory import SignatureFactory


class SignatureBuilder:
    _algorithm: JSONWebAlgorithm | None
    _detached: bool | None
    _jose_type: JOSEMediaType | None
    _payload: bytes | JSONWebToken | None
    _media_type: JOSEMediaType | None
    _serialization: Literal['compact', 'flattened', 'general'] | None
    _signer: ISigner[JSONWebKey] | None
    _using: JSONWebKey | None

    def __init__(
        self,
        factory: SignatureFactory | None = None
    ):
        self._algorithm = None
        self._detached = None
        self._factory = factory or SignatureFactory()
        self._jose_type = None
        self._media_type = None
        self._payload = None
        self._serialization = None
        self._signer = None
        self._using = None

    def build(
        self,
        signer: ISigner[JSONWebKey],
        sync: bool | None = None
    ) -> MultiSignature | Awaitable[MultiSignature]:
        self._signer = signer
        self._validate()
        assert self._algorithm
        assert self._serialization
        assert isinstance(self._payload, bytes)
        sig = self._factory.new(
            key=signer.signing_key(),
            alg=self._algorithm,
            content_type=self._media_type,
            envelope_type=self._jose_type
        )
        signing_input = sig.signing_input(self._payload)
        return (
            self.sign_sync(sig, message=signing_input)
            if sync is not False else
            self.sign_async(sig, message=signing_input)
        )

    def sign_sync(self, sig: Signature, message: bytes) -> MultiSignature:
        assert self._algorithm
        assert self._signer
        assert isinstance(self._payload, bytes)
        sig.signature = Base64(self._signer.sign(message, alg=self._algorithm))
        envelope = MultiSignature.new(payload=self._payload)
        envelope.add_signature(sig)
        return envelope

    async def sign_async(self, sig: Signature, message: bytes) -> MultiSignature:
        assert self._algorithm
        assert self._signer
        assert isinstance(self._payload, bytes)
        sig.signature = Base64(await self._signer.sign(message, alg=self._algorithm, sync=False))
        return MultiSignature(signatures=[sig], payload=self._payload)

    def compact(self):
        self._serialization = 'compact'
        return self

    def flattened(self):
        self._serialization = 'flattened'
        return self

    def general(self):
        self._serialization = 'general'
        return self

    def using(
        self,
        key: JSONWebKey | dict[str, Any] | str,
        *,
        alg: str | JSONWebAlgorithm | None = None
    ):
        if isinstance(key, dict):
            key = JSONWebKey.model_validate(key)
        if isinstance(key, str):
            key = JSONWebKey.model_validate_json(key)
        if not key.can_sign():
            raise ValueError("JSON Web Key (JWK) can not be used for signing.")
        if (alg := alg or key.alg) is None:
            raise ValueError("Unable to determine signing algorithm from key.")
        if isinstance(alg, str):
            alg = JSONWebAlgorithm.get(alg)
        alg.validate_key(key)
        self._algorithm = alg
        self._using = key
        self._signer = JSONWebKeySigner(key)
        return self

    def with_algorithm(self, alg: str | JSONWebAlgorithm):
        if isinstance(alg, str):
            alg = JSONWebAlgorithm.get(alg)
        self._algorithm = alg
        return self

    def with_payload(
        self,
        payload: bytes | dict[str, Any] | JSONWebToken,
        media_type: str | None = None
    ):
        if isinstance(payload, dict):
            payload = str.encode(json.dumps(payload), 'utf-8')
        self._payload = payload
        if media_type:
            self._media_type = JOSEMediaType.fromstring(media_type)
        return self

    def with_signer(
        self,
        signer: ISigner
    ) -> Self:
        self._signer = signer
        return self

    def _validate(self):
        #if not self._using:
        #    raise ValueError(
        #        f"Specify a signing key with {type(self).__name__}.using()"
        #    )
        #self._algorithm = self._algorithm or self._using.alg
        #if self._algorithm is None:
        #    raise ValueError(
        #        "No algorithm was specified and it could not be determined by "
        #        f"the provided key. Use {type(self).__name__}.with_signing_algorithm() "
        #        "to specify the algorithm or use a different key."
        #    )
        #self._algorithm.validate_key(self._using)
        if not self._payload:
            raise ValueError('No payload to sign was specified.')
        if isinstance(self._payload, JSONWebToken):
            if self._media_type is None:
                self._media_type = JOSEMediaType('application/jwt')
            self._payload = self._payload.dumps()
        else:
            if self._media_type is None:
                self._media_type = JOSEMediaType('application/octet-stream')

        # Default to compact serialization.
        if self._serialization is None:
            self._serialization = 'compact'

        # Figure out the JOSE object type.
        if self._media_type.find('jwt') == -1:
            self._jose_type = JOSEMediaType('JOSE')
            if self._serialization != 'compact':
                self._jose_type = JOSEMediaType('JOSE+JSON')