from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .bases._jsonwebalgorithm import JSONWebAlgorithm


_JWA_ALGORITHMS: dict[str, 'JSONWebAlgorithm'] = {}


def exists(name: str) -> bool:
    return name in _JWA_ALGORITHMS


def get(name: str):
    return _JWA_ALGORITHMS.get(name)


def register(impl: 'JSONWebAlgorithm'):
    if impl.name in _JWA_ALGORITHMS:
        raise ValueError(f"Algorithm already registered: {impl.name}")
    _JWA_ALGORITHMS[impl.name] = impl