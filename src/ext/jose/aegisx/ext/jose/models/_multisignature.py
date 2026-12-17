import functools
import json
from typing import cast
from typing import overload
from typing import Any
from typing import Awaitable
from typing import Literal
from typing import Self

import pydantic
import pydantic_core
from libcanonical.types import Base64
from libcanonical.utils.encoding import b64decode
from libcanonical.utils.encoding import b64encode

from aegisx.protocols import ISigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKeySigner
from aegisx.ext.jwk.models import JSONWebKey
from aegisx.ext.jose.types import JWSHeaderParameters
from ._container import Container
from ._josevalidationcontext import JOSEValidationContext
from ._factoryvalidationcontext import FactoryValidationContext
from ._signature import Signature
from ._signaturefactory import SignatureFactory


class MultiSignature(pydantic.BaseModel, Container):
    __module__ = 'aegisx.ext.jose'
    model_config = {'extra': 'forbid'}

    payload: bytes | None = pydantic.Field(
        default=None
    )

    signatures: list[Signature] = pydantic.Field(
        default=[]
    )

    _raw_payload: bytes | None = pydantic.PrivateAttr(
        default=None
    )

    _headers: JWSHeaderParameters  = pydantic.PrivateAttr(
        default_factory=JWSHeaderParameters
    )

    _serialization: Literal['compact', 'flattened', 'general'] = pydantic.PrivateAttr(
        default='compact'
    )

    @functools.cached_property
    def raw_payload(self):
        if isinstance(self._raw_payload, str):
            self._raw_payload = str.encode(self._raw_payload)
        return self._raw_payload

    @pydantic.field_serializer('payload', when_used='unless-none')
    def __serialize_payload(self, payload: bytes):
        match self.is_base64_encoded():
            case True:
                return b64encode(payload)
            case False:
                return self.payload

    @pydantic.model_validator(mode='wrap') # type: ignore
    @classmethod
    def __decode(
        cls,
        v: bytes | dict[str, Any] | Self,
        handler: pydantic.ModelWrapValidatorHandler[Self],
        info: pydantic.ValidationInfo[JOSEValidationContext]
    ) -> Self:
        # It is assumed that this is invoked through aegisx.ext.jose.inspect().
        payload = None
        if isinstance(v, bytes): 
            # JWS Compact Serialization.
            assert not info.context.is_factory()
            if v.count(b'.') != 2:
                raise ValueError("Unable to decode as JWS Compact Serialization.")
            protected, payload, signature = bytes.split(v, b'.')
            v = {
                'payload': (payload := payload or None),
                'signatures': [{'protected': protected, 'signature': Base64.fromb64(signature)}]
            }
        elif isinstance(v, dict):
            payload = v.get('payload')
            # Handle JWS flattened serialization.
            signatures = v.setdefault('signatures', [])
            if (sig := v.pop('signature', None)) and (protected := v.pop('protected', None)):
                assert not info.context.is_factory()
                signatures.append({
                    'protected': protected,
                    'signature': sig
                })
                if (header := v.pop('header', None)) is not None:
                    signatures[-1]['header'] = header
        self = handler(v)
        self._raw_payload = payload
        if info.context.is_factory() and payload is not None:
            self._raw_payload = b64encode(payload)

        return self

    @pydantic.model_validator(mode='after')
    def __validate(
        self,
        info: pydantic.ValidationInfo[JOSEValidationContext]
    ):
        if info.context.must_validate():
            if not self.signatures:
                raise ValueError('At least one signature is required.')
            # Check if headers provide different values for the b64 parameter
            # since that is an error.
            if len({s.header.b64 for s in self.signatures if s.header.b64 is not None}) > 1:
                raise ValueError(
                    'Signatures specified conflicting values for the "b64" '
                    'JWS header parameter.'
                )

            # Check if there are no conflicting headers.
            if len(self.signatures) > 1:
                # Check cty header
                if len(c := {x.header.cty for x in self.signatures if x.header.cty is not None}) > 1:
                    raise pydantic_core.PydanticCustomError(
                        'jws_header_conflict',
                        'Conflicting JWS header parameters values for "cty": {values}',
                        {'values': ', ' .join(sorted(c))}
                    )

                # Check typ header
                if len(c := {x.header.typ for x in self.signatures if x.header.typ is not None}) > 1:
                    raise pydantic_core.PydanticCustomError(
                        'jws_header_conflict',
                        'Conflicting JWS header parameters values for "typ": {values}',
                        {'values': ', ' .join(sorted(c))}
                    )

            info.context.validate_jws(self)
        if not info.context.is_factory():
            if self.is_base64_encoded() and self.payload is not None:
                self.payload = b64decode(self.payload)
        return self

    @classmethod
    def new(
        cls,
        payload: bytes | dict[str, Any] | None = None,
        ctx: JOSEValidationContext | None = None
    ):
        if isinstance(payload, bytes) or payload is None:
            payload = {'payload': payload}
        return cls.model_validate(payload, context=FactoryValidationContext())

    def add_signature(self, signature: Signature) -> None:
        self.signatures.insert(0, signature)

    def algorithms(self) -> set[JSONWebAlgorithm]:
        return {s.alg for s in self.signatures}

    def compact(self) -> bytes:
        if len(self.signatures) != 1:
            raise ValueError('JWS Compact Serialization requires exact one signature.')
        if self.has_unprotected_headers():
            raise ValueError('JWS Compact Serialization can not be used with unprotected headers.')
        payload = self.payload or b''
        if payload and self.is_base64_encoded():
            payload = b64encode(payload)
        return bytes.join(b'.', [
            self.signatures[0].protected.encode(),
            payload,
            b64encode(self.signatures[0].signature)
        ])

    def flattened(self) -> str:
        assert self.is_base64_encoded()
        if len(self.signatures) != 1:
            raise ValueError("JWS Flattened Serialization requires exactly one signature.")
        jws: dict[str, Any] = {
            'protected': bytes.decode(self.signatures[0].protected.encode()),
            'signature': str(self.signatures[0].signature)
        }
        unprotected = self.signatures[0].unprotected.dump()
        if unprotected:
            jws['header'] = unprotected
        if self.payload is not None:
            jws['payload'] = b64encode(self.payload, encoder=str)
        return json.dumps(jws)

    def general(self) -> str:
        return self.model_dump_json(
            by_alias=True,
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )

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

    @overload
    def sign(
        self,
        signer: ISigner[JSONWebKey] | JSONWebKey,
        *,
        alg: str | JSONWebAlgorithm | None = None,
        protected: JWSHeaderParameters | None = ...,
        header: JWSHeaderParameters | None = ...,
        factory: SignatureFactory | None = ...,
        media_type: str | None = None,
    ) -> Self:
        ...

    @overload
    def sign(
        self,
        signer: ISigner[JSONWebKey] | JSONWebKey,
        *,
        alg: str | JSONWebAlgorithm | None = None,
        protected: JWSHeaderParameters | None = ...,
        header: JWSHeaderParameters | None = ...,
        factory: SignatureFactory | None = ...,
        media_type: str | None = None,
        sync: Literal[False]
    ) -> Awaitable[Self]:
        ...

    def sign(
        self,
        signer: ISigner[JSONWebKey] | JSONWebKey,
        *,
        alg: str | JSONWebAlgorithm | None = None,
        factory: SignatureFactory | None = None,
        protected: JWSHeaderParameters | None = None,
        header: JWSHeaderParameters | None = None,
        media_type: str | None = None,
        sync: bool = True,
    ) -> Self | Awaitable[Self]:
        assert self.raw_payload is not None
        factory = factory or SignatureFactory()
        if isinstance(alg, str):
            alg = JSONWebAlgorithm.get(alg)
        if isinstance(signer, JSONWebKey):
            signer = JSONWebKeySigner(signer)
        s = factory.new(
            signer.signing_key(),
            cast(dict[str, Any], protected),
            alg=alg,
            content_type=media_type or self._headers.get('cty'),
            envelope_type=self._headers.get('typ'),
            unprotected=header
        )
        m = s.signing_input(self.raw_payload)
        return (
            self._sign_sync(signer, s, m)
            if sync else
            self._sign_async(signer, s, m)
        )

    def _sign_sync(
        self,
        signer: ISigner[JSONWebKey],
        s: Signature,
        m: bytes
    ) -> Self:
        s.signature = Base64(signer.sign(m, alg=s.alg))
        self.signatures.append(s)
        return self

    async def _sign_async(
        self,
        signer: ISigner[JSONWebKey],
        s: Signature,
        m: bytes
    ) -> Self:
        s.signature = Base64(await signer.sign(m, alg=s.alg, sync=False))
        self.signatures.append(s)
        return self

    def with_headers(self, headers: JWSHeaderParameters):
        self._headers = headers
        return self

    def with_serialization(
        self,
        format: Literal['compact', 'flattened', 'general']
    ):
        self._serialization = format
        return self

    def __bytes__(self):
        assert self.signatures
        assert self._serialization != 'compact'
        return self.general().encode('utf-8')