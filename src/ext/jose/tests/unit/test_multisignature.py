import pytest

from aegisx.ext import jose


@pytest.mark.parametrize("v", [
    'foo.bar.baz.taz.hello',
])
@pytest.mark.parametrize("as_bytes", [True, False])
def test_invalid_token_raises_validationerror(v: str | bytes, as_bytes: bool):
    with pytest.raises(jose.TokenSyntaxError):
        if as_bytes and not isinstance(v, bytes):
            v = v.encode()
        jose.inspect(v)