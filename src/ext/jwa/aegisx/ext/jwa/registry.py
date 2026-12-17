from typing import Literal
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aegisx.ext.jwk.models import JSONWebKey
    from .bases._jsonwebalgorithm import JSONWebAlgorithm


_JWA_ALGORITHMS: dict[str, 'JSONWebAlgorithm'] = {}


def exists(name: str) -> bool:
    return name in _JWA_ALGORITHMS


def get(name: str):
    return _JWA_ALGORITHMS.get(name)


def compatible(
    k: 'JSONWebKey',
    use: Literal['sig', 'enc'] | None = None
) -> set['JSONWebAlgorithm']:
    """Return a set containing all :class:`JSONWebAlgorithm` objects
    that can be used with the given :class:`~aegisx.ext.jwk.JSONWebKey`
    `k`.
    """
    return {
        alg for alg in _JWA_ALGORITHMS.values()
        if alg.is_compatible(k) and any([
            use == None,
            use == 'sig' and alg.can_sign(),
            use == 'enc' and (alg.can_encrypt() or alg.can_wrap())
        ])
    }


def register(impl: 'JSONWebAlgorithm'):
    if impl.name in _JWA_ALGORITHMS:
        raise ValueError(f"Algorithm already registered: {impl.name}")
    _JWA_ALGORITHMS[impl.name] = impl