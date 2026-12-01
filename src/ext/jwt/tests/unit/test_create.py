import datetime
from typing import Any

import pytest
import pydantic

from aegisx.ext import jwt


@pytest.mark.parametrize("claims", [
    {'iss': "foo"},
    {'foo': "bar"},
])
def test_create_preserves_claims(
    claims: dict[str, Any]
):
    t1 = jwt.create(claims, extra='allow')
    assert t1.model_fields_set == set(claims.keys())


def test_can_create_not_effective_token():
    now = datetime.datetime.now(datetime.timezone.utc)
    jwt.create({
        'nbf': now + datetime.timedelta(days=1) 
    })


def test_can_not_create_expired_token():
    now = datetime.datetime.now(datetime.timezone.utc)
    with pytest.raises(pydantic.ValidationError):
        jwt.create({
            'exp': now - datetime.timedelta(microseconds=1) 
        })
