import pydantic

from typing import Any
from typing import Union

from aegisx.ext.jwk.models import JSONWebKey
from .models import MultiSignature
from .models import Signature


__all__: list[str] = [
    'JSONWebKey'
]


def inspect(
    obj: bytes | str | dict[str, Any]
) -> Signature | MultiSignature:
    """Inspects a JOSE object."""
    if isinstance(obj, bytes):
        obj = bytes.decode(obj, 'utf-8')
    adapter = pydantic.TypeAdapter(
        Union[
            Signature,
            MultiSignature
        ]
    )
    return adapter.validate_python(obj, by_alias=True)