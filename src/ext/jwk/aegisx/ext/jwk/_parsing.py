from typing import Any

from .models import JSONWebKey
from .parser import KeyParser


__all__: list[str] = [
    'parse'
]


def parse(
    k: bytes | str | dict[str, Any],
    parser: KeyParser | None = None
):
    """Parse a (JSON-encoded) JSON Web Key into a :class:`JSONWebKey`
    instance.
    """
    return JSONWebKey.parse(k, parser=parser)