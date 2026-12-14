from typing import overload
from typing import Any
from typing import Awaitable
from typing import Literal

from aegisx.protocols import ISigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKey
from .bases import BaseSignatureVerifier
from .models import MultiSignature
from .models import Signature
from .models import SignatureFactory
from .types import HeaderParameterConflict
from .types import JWSHeaderParameters
from .types import TokenSyntaxError
from .types import TokenException
from ._signaturebuilder import SignatureBuilder


__all__: list[str] = [
    'encode',
    'inspect',
    'jws',
    'verify',
    'HeaderParameterConflict',
    'MultiSignature',
    'TokenException',
    'Signature',
    'SignatureBuilder',
    'SignatureFactory',
    'TokenSyntaxError',
]


@overload
def encode(
    k: JSONWebKey,
    payload: bytes | dict[str, Any],
    *,
    sync: Literal[True] = True,
    alg: str | None = ...,
    media_type: str | None = ...,
    signer: ISigner | None = ...,
    detached: bool = ...,
    header: JWSHeaderParameters | None = ...,
    format: Literal['compact', 'flattened', 'general'] = ...
) -> bytes: ...


@overload
def encode(
    k: JSONWebKey,
    payload: bytes | dict[str, Any],
    *,
    sync: Literal[False],
    alg: str | None = ...,
    media_type: str | None = ...,
    signer: ISigner | None = ...,
    detached: bool = ...,
    header: JWSHeaderParameters | None = ...,
    format: Literal['compact', 'flattened', 'general'] = ...
) -> Awaitable[bytes]: ...


def encode(
    k: JSONWebKey | dict[str, Any],
    payload: bytes | dict[str, Any],
    *,
    alg: str | None = None,
    media_type: str | None = None,
    signer: ISigner | None = None,
    detached: bool = False,
    header: JWSHeaderParameters | None = ...,
    format: Literal['compact', 'flattened', 'general'] = ...,
    sync: bool = True
) -> bytes | Awaitable[bytes]:
    ...


def jws(
    payload: bytes | None = None,
    detached: bool = False,
    encode: bool = True,
    cty: str | None = None,
    format: Literal['compact', 'flattened', 'general'] = 'compact'
) -> MultiSignature:
    ...


@overload
def verify(
    k: JSONWebKey | BaseSignatureVerifier,
    s: bytes | str,
    *,
    algorithms: set[str | JSONWebAlgorithm] | None = None,
    payload: bytes | None = None,
    cls: type[MultiSignature] = MultiSignature,
    min_signatures: int = 1,
    sync: Literal[True] = True
) -> Signature:
    ...


@overload
def verify(
    k: JSONWebKey | BaseSignatureVerifier,
    s: bytes | str,
    *,
    algorithms: set[str | JSONWebAlgorithm] | None = None,
    payload: bytes | None = None,
    cls: type[MultiSignature] = MultiSignature,
    min_signatures: int = 1,
    sync: Literal[False]
) -> Awaitable[Signature]:
    ...


def verify(
    k: JSONWebKey | BaseSignatureVerifier,
    s: bytes | str,
    *,
    algorithms: set[str | JSONWebAlgorithm] | None = None,
    payload: bytes | None = None,
    cls: type[MultiSignature] = MultiSignature,
    min_signatures: int = 1,
    sync: bool = True
) -> Signature | Awaitable[Signature]:
    ...


def inspect(
    obj: bytes | str | dict[str, Any]
) -> MultiSignature:
    ...