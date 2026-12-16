from typing import Any
from typing import Callable

import pydantic
import pytest

from aegisx.ext import jwk
from aegisx.ext.jwk.models import JSONWebKey


@pytest.mark.parametrize("alg,l,func,kwargs", [
    ('HS256', 31, jwk.symmetric, {'use': 'sig'}),
    ('HS384', 47, jwk.symmetric, {'use': 'sig'}),
    ('HS512', 63, jwk.symmetric, {'use': 'sig'}),
    ('RS256', 2047, jwk.rsa, {'use': 'sig'}),
    ('PS256', 2047, jwk.rsa, {'use': 'sig'}),
    ('A128KW', 15, jwk.symmetric, {'use': 'enc'}),
    ('A128KW', 17, jwk.symmetric, {'use': 'enc'}),
    ('A192KW', 23, jwk.symmetric, {'use': 'enc'}),
    ('A192KW', 25, jwk.symmetric, {'use': 'enc'}),
    ('A256KW', 31, jwk.symmetric, {'use': 'enc'}),
    ('A256KW', 33, jwk.symmetric, {'use': 'enc'}),
    ('A128GCMKW', 15, jwk.symmetric, {'use': 'enc'}),
    ('A128GCMKW', 17, jwk.symmetric, {'use': 'enc'}),
    ('A192GCMKW', 23, jwk.symmetric, {'use': 'enc'}),
    ('A192GCMKW', 25, jwk.symmetric, {'use': 'enc'}),
    ('A256GCMKW', 31, jwk.symmetric, {'use': 'enc'}),
    ('A256GCMKW', 33, jwk.symmetric, {'use': 'enc'}),
    ('A128GCM', 15, jwk.symmetric, {'use': 'enc'}),
    ('A128GCM', 17, jwk.symmetric, {'use': 'enc'}),
    ('A192GCM', 23, jwk.symmetric, {'use': 'enc'}),
    ('A192GCM', 25, jwk.symmetric, {'use': 'enc'}),
    ('A256GCM', 31, jwk.symmetric, {'use': 'enc'}),
    ('A256GCM', 33, jwk.symmetric, {'use': 'enc'}),
    ('A128CBC-HS256', 15, jwk.symmetric, {'use': 'enc'}),
    ('A128CBC-HS256', 17, jwk.symmetric, {'use': 'enc'}),
    ('A192CBC-HS384', 23, jwk.symmetric, {'use': 'enc'}),
    ('A192CBC-HS384', 25, jwk.symmetric, {'use': 'enc'}),
    ('A256CBC-HS512', 31, jwk.symmetric, {'use': 'enc'}),
    ('A256CBC-HS512', 33, jwk.symmetric, {'use': 'enc'}),
])
def test_key_length_is_enforced_with_algorithm(
    alg: str,
    l: int,
    func: Callable[..., JSONWebKey],
    kwargs: Any
):
    with pytest.raises(pydantic.ValidationError):
        func(length=l, alg=alg, **kwargs)


@pytest.mark.parametrize("alg,l,func,kwargs", [
    ('HS256', 32, jwk.symmetric, {'use': 'sig'}),
    ('HS256', 33, jwk.symmetric, {'use': 'sig'}),
    ('HS384', 48, jwk.symmetric, {'use': 'sig'}),
    ('HS384', 49, jwk.symmetric, {'use': 'sig'}),
    ('HS512', 64, jwk.symmetric, {'use': 'sig'}),
    ('HS512', 65, jwk.symmetric, {'use': 'sig'}),
    ('RS256', 2048, jwk.rsa, {'use': 'sig'}),
    ('PS256', 2048, jwk.rsa, {'use': 'sig'}),
    ('A128KW', 16, jwk.symmetric, {'use': 'enc'}),
    ('A192KW', 24, jwk.symmetric, {'use': 'enc'}),
    ('A256KW', 32, jwk.symmetric, {'use': 'enc'}),
    ('A128GCM', 16, jwk.symmetric, {'use': 'enc'}),
    ('A192GCM', 24, jwk.symmetric, {'use': 'enc'}),
    ('A256GCM', 32, jwk.symmetric, {'use': 'enc'}),
    ('A128GCM', 16, jwk.symmetric, {'use': 'enc'}),
    ('A192GCM', 24, jwk.symmetric, {'use': 'enc'}),
    ('A256GCM', 32, jwk.symmetric, {'use': 'enc'}),
    ('A128CBC-HS256', 32, jwk.symmetric, {'use': 'enc'}),
    ('A192CBC-HS384', 48, jwk.symmetric, {'use': 'enc'}),
    ('A256CBC-HS512', 64, jwk.symmetric, {'use': 'enc'}),
])
def test_valid_key_length(
    alg: str,
    l: int,
    func: Callable[..., JSONWebKey],
    kwargs: Any
):
    func(length=l, alg=alg, **kwargs)