import functools
from typing import Any
from typing import ClassVar
from typing import Self

import pydantic
from libcanonical.types import Base64
from libcanonical.utils.encoding import b64encode

from aegisx.protocols import ISignatureVerifier
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.models import JSONWebKey
from ._jwsheader import JWSHeader
from ._jwsprotectedheader import JWSProtectedHeader


class Signature(pydantic.BaseModel):
    """Represents a signature on the JWS General Serialization syntax as specified
    in :rfc:`7515`. This class also serves as the base class for the JWS Flattened
    Serialization syntax. See also :class:`SignatureWithPayload`.
    """
    __module__ = 'aegisx.ext.jose'
    __parameters__: ClassVar[set[str]] = JWSHeader.__parameters__
    model_config = {
        'populate_by_name': True,
        'serialize_by_alias': True
    }

    protected: JWSProtectedHeader = pydantic.Field(
        default_factory=JWSProtectedHeader
    )

    unprotected: JWSHeader = pydantic.Field(
        default_factory=JWSHeader,
        alias='header'
    )

    signature: Base64 = pydantic.Field(
        default_factory=Base64
    )

    _raw_payload: bytes | None = pydantic.PrivateAttr(
        default=None
    )

    _raw_protected: bytes | None = pydantic.PrivateAttr(
        default=None
    )

    @functools.cached_property
    def header(self) -> JWSProtectedHeader:
        if not self.protected.is_disjoint(self.unprotected):
            raise ValueError(
                "The JWS Protected Header and the JWS Unprotected Header "
                "must be disjoint."
            )
        return JWSProtectedHeader.model_validate({
            **self.unprotected.model_dump(
                exclude_defaults=True,
                exclude_none=True,
                exclude_unset=True
            ),
            **self.protected.model_dump(
                exclude_defaults=True,
                exclude_none=True,
                exclude_unset=True
            ),
        })

    @pydantic.model_validator(mode='wrap')
    @classmethod
    def __decode(
        cls,
        v: bytes | str | dict[str, Any],
        handler: pydantic.ModelWrapValidatorHandler[Self]
    ) -> Self:
        raw_protected = None
        assert not isinstance(v, str)
        if isinstance(v, dict) and isinstance(v.get('protected'), bytes):
            raw_protected = v['protected']
        self = handler(v)
        self._raw_protected = raw_protected
        assert isinstance(self._raw_protected, bytes) or self._raw_protected is None
        return self

    @pydantic.model_validator(mode='after')
    def __validate_parameters(self):
        # The "alg" parameter is mandatory "The "alg" (algorithm) Header
        # Parameter MUST be present in the JOSE Header, with the algorithm
        # value accurately representing the algorithm used to construct the
        # JWS Signature."
        if not self.header.alg:
            raise ValueError(f"The JOSE object must specify a valid algorithm.")

        # RFC 7797 §7 "For interoperability reasons, JSON Web Tokens [JWT] MUST
        # NOT use "b64" with a "false" value."
        if self.header.b64 is False and self.is_jwt():
            raise ValueError("A JSON Web Token (JWT) must not use b64=False.")

        # The "b64" value is a JSON boolean, with a default value of "true". 
        # When used, this Header Parameter MUST be integrity protected;
        # therefore, it MUST occur only within the JWS Protected Header.
        if self.unprotected.has('b64'):
            raise ValueError(
                'The "b64" JWS header parameter must be in the protected '
                'header.'
            )

        # When used, this Header Parameter MUST be integrity
        # protected; therefore, it MUST occur only within the
        # JWS Protected Header.
        if self.unprotected.has('crit'):
            raise ValueError(
                'The "crit" JWS header parameter must be in the protected '
                'header.'
            )

        if (k := self.header.jwk):
            # Check if the "alg" parameter matches with the JWK "alg"
            # claim.
            if k.alg != self.alg:
                raise NotImplementedError
            # Check if the "kid" parameter matches with the JWK "kid"
            # claim.
            if self.header.kid and k.kid and self.header.kid != k.kid:
                raise NotImplementedError

        return self

    @pydantic.field_serializer('protected', mode='plain')
    def __serialize_protected(self, v: JWSHeader) -> str:
        return bytes.decode(v.encode())

    @functools.cached_property
    def alg(self) -> JSONWebAlgorithm:
        assert self.header.alg is not None
        return self.header.alg

    @functools.cached_property
    def typ(self) -> str | None:
        return self.header.typ

    def dumps(self) -> str:
        return self.model_dump_json(
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )

    def encode(self) -> bytes:
        return self._raw_protected or b64encode(self.dumps())

    def is_encoded(self) -> bool:
        """Return ``True`` if the payload is base64-urlencoded."""
        return self.header.b64 in {None, True}

    def is_jwt(self) -> bool:
        """Return ``True`` if the payload is a JWT."""
        return str.lower(self.header.typ or '') in {'application/jwt'}

    def is_signed(self) -> bool:
        """Return ``True`` if the instance is already signed."""
        return bool(self.signature)

    def is_jose_payload(self) -> bool:
        """Return ``True`` if the signed payload is a JOSE object e.g. JSON
        Web Signature (JWS) or JSON Web Encryption (JWE).
        """
        return self.header.cty in {'JWT', 'JOSE', 'JOSE+JSON'}

    def is_unprotected(self) -> bool:
        return not bool(self.unprotected.model_fields_set)

    def sign(self, k: JSONWebKey, payload: bytes):
        """Signs the :class:`Signature` using the given :class:`JSONWebKey` `k`."""
        assert self.alg is not None
        self.signature = Base64(k.sign(self.signing_input(payload), alg=self.alg))

    def signing_input(self, payload: bytes, encode: bool = True, verify: bool = False) -> bytes:
        # Per RFC 7515 "The input to the digital signature or MAC computation.
        # Its value is ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' ||
        # BASE64URL(JWS Payload))."
        if verify:
            assert self.protected.raw
        assert isinstance(payload, bytes), repr(payload)
        m = b'.'.join([
            self.protected.raw or self.protected.encode(),
            payload
        ])
        return m

    def verify(self, verifier: ISignatureVerifier, message: bytes):
        return verifier.verify(bytes(self.signature), message, alg=self.alg)
