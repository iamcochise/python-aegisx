import json
from typing import Any

import pytest
from libcanonical.utils.encoding import b64decode

from aegisx.ext import jwt


@pytest.mark.parametrize("claims", [
    {'iss': "foo"},
    {'foo': "bar"},
])
def test_serialize_preserves_claims(
    claims: dict[str, Any]
):
    t1 = jwt.create(claims, extra='allow')
    t2 = jwt.parse(t1.encode(), extra='allow')
    assert t1 == t2


def test_single_audience_is_serialized_to_string():
    t = jwt.parse({'aud': 'foo'}, audience={'foo'})
    c = json.loads(b64decode(t.encode()))
    assert 'aud' in c
    assert c['aud'] == 'foo'