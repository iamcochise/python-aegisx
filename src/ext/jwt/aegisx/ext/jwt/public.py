import datetime
import json
import re
from typing import Any
from typing import Literal
from typing import TypeVar

import pydantic
from libcanonical.utils.encoding import b64decode

from .models import TokenBuildContext
from .models import JSONWebToken
from .models import TokenValidationContext
from .models import TokenValidationProfile
from .types import InvalidToken


T = TypeVar('T', bound=JSONWebToken, default=JSONWebToken)


def create(
    claims: dict[str, Any],
    cls: type[T]  = JSONWebToken,
    extra: Literal['allow', 'forbid'] = 'forbid',
    leeway: int = 10,
    now: datetime.datetime | None = None
) -> T:
    adapter = pydantic.TypeAdapter(cls)
    return adapter.validate_python(claims, extra=extra, context=TokenBuildContext())


def deserialize(
    t: bytes | str | dict[str, Any]
) -> dict[str, Any]:
    """Deserializes a JSON Web Token (JWT) from a string or byte-sequence
    that is either base64-encoded JSON or plain JSON.
    """
    try:
        if isinstance(t, (bytes, str)) and t[0:1] in {b'{', '{'}:
            # Assume JSON encoding.
            t = json.loads(t)
        elif isinstance(t, (bytes, str)) and t[0:2] in {b'ey', 'ey', b'e30', 'e30'}:
            # Assume base64 encoding
            t = json.loads(b64decode(t))
    except Exception:
        # Catches any decoding exception, but since finally checks if
        # t is a dictionary, no further action is required.
        pass
    finally:
        if not isinstance(t, dict):
            raise ValueError("Token could not be decoded.")
    return t


def inspect(
    t: bytes | str | dict[str, Any],
    cls: type[T] = JSONWebToken
) -> T:
    """Inspects a JSON Web Token (JWT) without performing validation."""
    profile = TokenValidationContext[cls](
        profile=TokenValidationProfile(kind=cls)
    )
    return profile.inspect(deserialize(t))


def parse(
    t: bytes | str | dict[str, Any],
    profile: TokenValidationProfile[T] | None = None,
    audience: set[str] | None = None,
    subjects: set[str | re.Pattern[str]] | None = None,
    cls: type[T] | None = None,
    extra: Literal['allow', 'forbid'] = 'forbid',
    required: set[str] | None = None,
    leeway: int = 10,
    max_age: int | None = None
) -> T:
    """Parses a JSON Web Token (JWT).

    Args:
        t (bytes, str or dict): the JWT, either a string, bytes or
            dictionary.
        profile (TokenValidationProfile): the token validation profile
            to use. Default is ``None``, meaning that only the
            validation rules from :rfc:`7519` are applied.
        audience (set): specifies the accepted audience for the input
            token ``t``. If audience is ``None`` (the default) or an
            empty set, then any token that specifies the ``aud`` claim
            is rejected. If both ``audience`` and ``profile`` are
            provided, ``audience`` is ignored.
        subjects (set[str | re.Pattern]): a set specifying the allowed values
            for the ``sub`` claim. May contain strings or :class:`re.Pattern`
            objects.
        cls (type): a :class:`JSONWebToken` (or subclass) type. If both
            ``cls`` and ``profile`` are provided, ``cls`` is ignored.
        extra (str): specifies if non-standard claims are accepted. Note that
            if the `required` parameter is provided, extra claims are always
            accepted even if ``extra='forbid'``.
        required (set[str]): specifies the claims that must be present in
            the JWT.
        leeway (int): margin accounting for clock skew, in seconds.
            Defaults to 10 seconds.
        max_age (int): maximum age of the token in seconds, based on the ``iat``
            claim. If the token does not specify the ``iat`` claim, it is
            rejected.

    Returns:
        :class:`JSONWebToken`
    """
    if required:
        extra = 'allow'
    profile = profile or TokenValidationProfile[T].model_validate({
        'audience': audience,
        'kind': cls or JSONWebToken,
        'claims': {x: {'essential': True} for x in (required or set())},
        'max_age': max_age,
        'max_clock_skew': leeway,
        'subjects': subjects
    })
    ctx = TokenValidationContext[cls or JSONWebToken](profile=profile)
    token = ctx.validate_token(deserialize(t), extra=extra)
    if ctx.errors:
        raise InvalidToken(context=ctx)
    assert ctx.is_valid()
    return token