import json
from typing import Any

import pytest
from libcanonical.utils.encoding import b64decode

from aegisx.ext import jwt


@pytest.mark.parametrize("claims", [
    {'iss': "foo"},
])
def test_serialize_preserves_claims(
    claims: dict[str, Any]
):
    t1 = jwt.validate(claims)
    t2 = jwt.validate(t1.serialize())
    assert t1.iss == t2.iss


def test_single_audience_is_serialized_to_string():
    t = jwt.validate({'aud': 'foo'})
    c = json.loads(b64decode(t.serialize()))
    assert 'aud' in c
    assert c['aud'] == 'foo'