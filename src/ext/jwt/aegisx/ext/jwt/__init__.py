"""
The :mod:`aegisx.ext.jwt` package provides a public interface to
create, validate and inspect JSON Web Tokens (JWTs).

Functions
---------

.. autofunction:: validate

Classes
-------

.. autoclass:: JSONWebToken
    :members:
    :member-order: groupwise
    :exclude-members: model_config
"""
import json
from typing import Any
from typing import Literal
from typing import TypeVar

import pydantic
from libcanonical.utils.encoding import b64decode

from .models import JSONWebToken
from .models import JSONWebTokenValidationPolicy


__all__: list[str] = [
    'JSONWebToken',
    'create',
    'validate'
]


T = TypeVar('T', bound=JSONWebToken)


def validate(
    t: bytes | dict[str, Any],
    required: set[str] | None = None,
    audience: set[str] | None = None,
    issuers: set[str] | None = None,
    max_age: int | None = None,
    scope: set[str] | None = None,
    cls: type[T] = JSONWebToken,
    mode: Literal['strict', 'lax', 'none'] = 'strict',
    extra: Literal['allow', 'forbid', 'ignore'] = 'forbid',
    policy: JSONWebTokenValidationPolicy | None = None
) -> T:
    """Validate and decode a JSON Web Token claims payload against a validation policy.

    .. code:: python

        from aegisx.ext import jwt

        t = jwt.validate({'iss': 'foo'})

    :param t: The JWT claims payload as a dictionary or Base64-encoded JSON bytes.
    :param required: Optional set of claim names that must be present. Ignored
        when ``policy`` is provided.
    :param audience: Optional set of allowed audience (``aud``) values. Ignored
        when ``policy`` is provided.
    :param issuers: Optional set of trusted issuer (``iss``) values. Ignored
        when ``policy`` is provided.
    :param max_age: Optional maximum token age in seconds. Ignored when
        ``policy`` is provided.
    :param scope: Optional set of required scope values. Ignored when
        ``policy`` is provided.
    :param cls: The target :class:`JSONWebToken` model class (or subclass) to
        validate into. Defaults to :class:`JSONWebToken`.
    :param mode: Validation strictness mode (``'strict'``, ``'lax'``, or
        ``'none'``). Defaults to ``'strict'``. Ignored when ``policy`` is provided.
    :param extra: Policy for handling unknown claims (``'allow'``, ``'forbid'``,
        or ``'ignore'``). Defaults to ``'forbid'``. Ignored when ``policy`` is
        provided.
    :param policy: Optional preconfigured :class:`JSONWebTokenValidationPolicy`.
        When ``None``, a policy is constructed from the individual validation
        parameters.
    :return: A validated instance of ``cls``. Defaults to :class:`JSONWebToken`.
    """
    adapter: pydantic.TypeAdapter[T] = pydantic.TypeAdapter(cls)
    if isinstance(t, bytes):
        t = json.loads(b64decode(t))
    if policy is None:
        policy = JSONWebTokenValidationPolicy.model_validate({
            'mode': mode,
            'extra': extra,
            'action': 'use',
            'required': required,
            'audience': audience,
            'issuers': issuers,
            'max_age': max_age,
            'scope': scope
        })
    return adapter.validate_python(t, context=policy, extra=policy.extra)


def create(
    claims: dict[str, Any],
    *,
    cls: type[T] = JSONWebToken,
    extra: Literal['allow', 'forbid'] = 'forbid'
) -> T:
    """Create and validate a JSON Web Token model from a dictionary of claims.

    :param claims: Dictionary containing the JWT claims to validate.
    :param cls: The target :class:`JSONWebToken` model class (or subclass) to
        instantiate. Defaults to :class:`JSONWebToken`.
    :param extra: Policy for handling unknown claims (``'allow'`` or ``'forbid'``).
        Defaults to ``'forbid'``.
    :return: A validated instance of ``cls``. Default is :class:`JSONWebToken`.
    """
    a: pydantic.TypeAdapter[T] = pydantic.TypeAdapter(cls)
    p = JSONWebTokenValidationPolicy(action='create', extra=extra)
    return a.validate_python(claims, context=p, extra=p.extra)