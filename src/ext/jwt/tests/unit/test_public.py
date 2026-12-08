from typing import Any

import pytest
from libcanonical.utils.encoding import b64encode_json

from aegisx.ext import jwt


@pytest.mark.parametrize("t", [
    b'{"sub": "foo"}',
    b64encode_json({'sub': 'foo'}),
    {'sub': 'foo'}
])
def test_serialize_allows_formats(t: Any):
    t = jwt.parse(t)
    assert t.sub == 'foo'


@pytest.mark.parametrize("t", [
    b'{"sub": "foo"}a',
    b64encode_json({'sub': 'foo'}) + b'a',
    []
])
def test_serialize_raises_valueerror_on_incorrect_encoding(t: Any):
    with pytest.raises(ValueError):
        t = jwt.parse(t)


@pytest.mark.parametrize("t", [
    b'{"aud": "foo"}',
    b64encode_json({'aud': 'foo'})
])
def test_inspect_token(t: Any):
    t = jwt.inspect(t)
    assert t.aud == {'foo'}
    with pytest.raises((jwt.InvalidToken, ValueError)):
        jwt.parse(t)