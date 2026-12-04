import functools
from typing import Any
from typing import cast

import pydantic
from libcanonical.types import Base64
from libcanonical.utils.encoding import b64decode
from libcanonical.utils.encoding import b64decode_json

from aegisx.ext.jwa import JSONWebAlgorithm
from ._container import Container
from ._jwsheader import JWSHeader


class Signature(pydantic.BaseModel, Container):
    """Represents a signature on the JWS General Serialization syntax as specified
    in :rfc:`7515`. This class also serves as the base class for the JWS Flattened
    Serialization syntax. See also :class:`SignatureWithPayload`.
    """
    model_config = {
        'populate_by_name': True,
        'serialize_by_alias': True
    }

    protected: JWSHeader = pydantic.Field(
        default_factory=JWSHeader
    )

    unprotected: JWSHeader = pydantic.Field(
        default_factory=JWSHeader,
        alias='header'
    )

    signature: Base64 = pydantic.Field(
        default_factory=Base64
    )

    @functools.cached_property
    def header(self) -> JWSHeader:
        if not self.protected.is_disjoint(self.unprotected):
            raise ValueError(
                "The JWS Protected Header and the JWS Unprotected Header "
                "must be disjoint."
            )
        return JWSHeader.model_validate({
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

    @pydantic.field_validator('protected', mode='before')
    def decode_protected(cls, v: bytes | str | dict[str, Any]) -> dict[str, Any]:
        if isinstance(v, bytes):
            # TODO: This can be a JSON-object OR a compact encoding,
            # but utf-8 should work in both cases.
            v = bytes.decode(v, encoding='utf-8')
        if isinstance(v, str):
            # v is a base64-encoded JSON object
            v = cast(dict[str, Any], b64decode_json(v)) # Let other validators handle list error
        return v

    @pydantic.model_validator(mode='before')
    def decode(cls, v: bytes | str | dict[str, Any]) -> dict[str, Any]:
        if isinstance(v, bytes):
            # TODO: This can be a JSON-object OR a compact encoding,
            # but utf-8 should work in both cases.
            v = bytes.decode(v, encoding='utf-8')
        if isinstance(v, str):
            if not (str.count(v, '.') == 2 and str.startswith(v, 'ey')):
                raise ValueError("Invalid JWS compact serialization.")
            # Compact encoding, but may fail on non-utf-8 strings.
            protected, payload, signature = str.split(v, '.')
            v = {
                'protected': protected,
                'payload': payload,
                'signature': signature
            }
        return v

    @pydantic.model_validator(mode='after')
    def validate_claims(self):
        # If there is a signature, then the 'alg' claim must not be None,
        # as it is considered a signed JWS.
        if not self.header.alg:
            raise ValueError(f"The JOSE object must specify a valid algorithm.")

        # RFC 7797 §7 "For interoperability reasons, JSON Web Tokens [JWT] MUST
        # NOT use "b64" with a "false" value."
        if self.header.b64 is False and self.is_jwt():
            raise ValueError("A JSON Web Token (JWT) must not use b64=False.")

        # If b64=false then the payload is assumed base64-urlencoded.
        if self.header.b64 in (None, True) and self.payload:
            self.payload = b64decode(self.payload)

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

        return self

    @functools.cached_property
    def alg(self) -> JSONWebAlgorithm:
        assert self.header.alg is not None
        return self.header.alg

    @functools.cached_property
    def typ(self) -> str | None:
        return self.header.typ

    def is_encoded(self) -> bool:
        """Return ``True`` if the payload is base64-urlencoded."""
        return self.header.b64 in {None, True}

    def is_jwt(self):
        """Return ``True`` if the payload is a JWT."""
        return str.lower(self.header.typ or '') in {'jwt'}

    def is_signed(self):
        """Return ``True`` if the instance is already signed."""
        return bool(self.signature)