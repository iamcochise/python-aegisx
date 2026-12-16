from typing import Any

from .models import JSONWebKey
from .utils import KeyParser


__all__: list[str] = [
    'parse'
]


def parse(
    k: bytes | str | dict[str, Any],
    parser: KeyParser | None = None,
    encoding: str | None = None
) -> JSONWebKey:
    """Parse a (JSON-encoded) JSON Web Key into a :class:`JSONWebKey`
    instance.

    The `k` argument may be either a :class:`bytes` or :class:`string`
    holding an *encoded* JWK - as PEM or JSON. When `k` is a :class:`dict`,
    then it must be a syntactically valid JWK.
    """
    return JSONWebKey.parse(k, parser=parser)