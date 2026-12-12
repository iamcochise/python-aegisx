import pydantic

from typing import Any

from aegisx.ext.jwk.models import JSONWebKey
from .models import MultiSignature
from .models import Signature
from ._signaturebuilder import SignatureBuilder
from ._signaturefactory import SignatureFactory


__all__: list[str] = [
    'inspect',
    'JSONWebKey',
    'MultiSignature',
    'Signature',
    'SignatureBuilder',
    'SignatureFactory',
]


def inspect(
    obj: bytes | str | dict[str, Any]
) -> MultiSignature:
    """Inspects a JOSE object."""
    if isinstance(obj, str):
        obj = str.encode(obj, 'utf-8')
    adapter = pydantic.TypeAdapter(MultiSignature)
    return adapter.validate_python(obj, by_alias=True)