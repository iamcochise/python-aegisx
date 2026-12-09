from typing import NotRequired
from typing import TypedDict
from typing import Union
from typing import TYPE_CHECKING

from libcanonical.types import Base64
from libcanonical.types import HTTPSResourceLocator

from aegisx.types import X509Certificate
if TYPE_CHECKING:
    from aegisx.ext.jwa import JSONWebAlgorithm
    from aegisx.ext.jwk.models import JSONWebKey


class JWSHeaderParameters(TypedDict):
    alg: NotRequired[Union['JSONWebAlgorithm', None]]
    jku: NotRequired[HTTPSResourceLocator | None]
    jwk: NotRequired[Union['JSONWebKey', None]]
    kid: NotRequired[str | None]
    x5u: NotRequired[HTTPSResourceLocator | None]
    x5c: NotRequired[list[X509Certificate] | None]
    x5t: NotRequired[Base64 | None]
    x5t_s256: NotRequired[Base64 | None]
    typ: NotRequired[str | None]
    cty: NotRequired[str | None]
    crit: NotRequired[set[str]]

    # 	RFC 7797, Section 3
    b64: NotRequired[bool | None]