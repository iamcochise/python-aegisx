import pydantic
import pytest

from aegisx.ext import jose
from aegisx.ext.jose import MultiSignature


@pytest.mark.parametrize("v", [
    'foo.bar.baz.taz.hello',
])
@pytest.mark.parametrize("as_bytes", [True, False])
def test_invalid_token_raises_validationerror(v: str | bytes, as_bytes: bool):
    with pytest.raises(pydantic.ValidationError, match='Invalid JWS compact encoding.'):
        if as_bytes and not isinstance(v, bytes):
            v = v.encode()
        jose.inspect(v)


def test_signatures_are_always_required():
    with pytest.raises(pydantic.ValidationError, match='At least one signature is required.*'):
        MultiSignature.model_validate({'payload': f'foo'})