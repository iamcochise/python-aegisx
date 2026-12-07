import json
from typing import Any
from typing import Literal

import pydantic
from libcanonical.types import Base64
from libcanonical.utils.encoding import b64decode
from libcanonical.utils.encoding import b64encode

from aegisx.protocols import ISigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKey
from ..types import JWSHeaderParameters
from ._container import Container
from ._signature import Signature
from ._josevalidationcontext import JOSEValidationContext
from ._signature import Signature


class MultiSignature(pydantic.BaseModel, Container):
    payload: bytes | None = pydantic.Field(
        default=None
    )

    signatures: list[Signature] = pydantic.Field(
        default=[]
    )

    @pydantic.model_validator(mode='before')
    def _decode_token(cls, v: Any) -> Any:
        if isinstance(v, bytes):
            v = bytes.decode(v)
        if isinstance(v, str):
            if not v.count('.') == 2:
                raise ValueError("Invalid JWS compact encoding.")
            _, payload, _ = str.split(v, '.')
            v = {
                'payload': payload,
                'signatures': [v]
            }
        return v

    @pydantic.model_validator(mode='after')
    def _validate(
        self,
        info: pydantic.ValidationInfo[JOSEValidationContext | None]
    ):
        ctx = info.context or JOSEValidationContext()
        if ctx.action == 'use':
            if not self.signatures:
                raise ValueError('At least one signature is required.')
            if len(self.signatures) > 1: # pragma: no cover
                raise ValueError("JWS General Serialization is not supported.")
            if not self.is_base64_encoded():
                assert self.payload is not None
                self.payload = b64decode(self.payload)
        return self

    @classmethod
    def new(cls, payload: bytes | None = None, ctx: JOSEValidationContext | None = None):
        ctx = ctx or JOSEValidationContext()
        ctx.action = 'create'
        return cls.model_validate({'payload': payload}, context=ctx)

    def add_signature(self, signature: Signature) -> None:
        self.signatures.insert(0, signature)

    def compact(self) -> str:
        if len(self.signatures) != 1:
            raise TypeError('Compact encoding requires exact one signature.')
        assert self.payload
        return str.join('.', [
            bytes.decode(self.signatures[0].protected.encode()),
            b64encode(self.payload, encoder=str),
            b64encode(self.signatures[0].signature, encoder=str)
        ])

    def decode(self) -> bytes:
        if not self.payload:
            raise NotImplementedError
        if not self.is_base64_encoded():
            raise NotImplementedError
        return b64decode(self.payload)

    def has_unprotected_headers(self):
        return any([not x.is_unprotected() for x in self.signatures])

    def is_base64_encoded(self):
        return any([x.header.b64 is not False for x in self.signatures])

    def is_detached(self) -> bool:
        return not self.has_payload()

    def serialize(self, format: Literal['compact', 'flattened', 'general']):
        assert format in {'compact', 'flattened', 'literal'}
        if format == 'compact' and len(self.signatures) != 1:
            raise ValueError(
                'JWS Compact Serialization requires exactly one '
                'signature.'
            )
        if format == 'compact' and self.has_unprotected_headers():
            raise ValueError(
                'JWS Compact Serialization can not be used if unprotected '
                'header parameters are specified.'
            )
        data = self.model_dump(
            mode='json',
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )
        if self.is_base64_encoded():
            data['payload'] = b64encode(data['payload'], encoder=str)
        match format:
            case 'compact':
                t = str.join('.', [
                    data['signatures'][0]['protected'],
                    # TODO: b64 support
                    data['payload'],
                    data['signatures'][0]['signature']
                ])
            case 'flattened':
                raise NotImplementedError
            case 'general':
                t = json.dumps(data)
        return t

    def sign(
        self,
        signer: ISigner,
        alg: JSONWebAlgorithm,
        *,
        payload: bytes | None = None,
        encode: bool = True,
        params: JWSHeaderParameters | None = None,
        sync: bool | None = None
    ):
        if self.payload is None and payload is None:
            raise TypeError(
                'The "payload" parameter can not be None if the '
                'MultiSignature itself does not have a payload.'
            )
        if self.payload is not None and payload is not None:
            raise TypeError(
                'The "payload" parameter must be None if the '
                'MultiSignature already has a payload.'
            )
        self.payload = payload or self.payload
        assert self.payload is not None

        # Create the protect JWS Header.
        params = {**(params or {}), 'alg': alg}
        if not encode:
            # If instructed to not uses base64 encoding.
            params['b64'] = False
            params['crit'] = {'b64'}

        sig = Signature.model_validate({'protected': params})
        return self._sign(signer, sig, sig.signing_input(self.payload), sync=sync)

    def validate_signature(self, signature: Signature) -> None:
        # Invoke when adding a Signature to the MultiSignature object. Must check
        # if the header parameters are compatible (TODO).
        pass

    def verify(self, k: JSONWebKey, payload: bytes) -> bool:
        """Verify that at least one signature on the :class:`MultiSignature`
        is valid.
        """
        # TODO: This is not very efficient.
        verified = False
        for sig in self.signatures:
            assert sig.alg
            signing_input = sig.signing_input(payload, encode=False)
            if k.verify(sig.signature, signing_input, alg=sig.alg):
                verified = True
                break
        return verified

    def _sign(self, signer: ISigner, s: Signature, signing_input: bytes, sync: bool | None):
        assert s.alg is not None
        return (
            self._sign_sync(signer, s, signing_input)
            if sync is not False else
            self._sign_async(signer, s, signing_input)
        )

    def _sign_sync(self, signer: ISigner, s: Signature, signing_input: bytes):
        s.signature = Base64(signer.sign(signing_input, alg=s.alg))
        self.signatures.insert(0, s)
        return self

    async def _sign_async(self, signer: ISigner, s: Signature, signing_input: bytes):
        s.signature = Base64(await signer.sign(signing_input, alg=s.alg, sync=False))
        self.signatures.insert(0, s)
        return self