import itertools
from typing import Any
from typing import Union
from typing import TYPE_CHECKING

import pydantic
from libcanonical.utils.encoding import b64encode

from aegisx.ext import jwa
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.types import KeyUseType
from .jsonwebkey import JSONWebKey
if TYPE_CHECKING:
    from aegisx.ext.jose.models import JOSEHeader


class JSONWebKeySet(pydantic.BaseModel):
    """A set of :class:`JSONWebKey` instances that serializes to a
    JSON Web Key Set as specified in :rfc:`7517`.

    .. code-block:: python

        from aegisx.ext import jwk

        k = jwk.ec('P-256')
        jwks = jwk.JSONWebKeySet(keys=[k])

        # Alternatively you can manually add the key.
        jwks = jwk.JSONWebKeySet()
        jwks.add(k)
        assert k in jwks

        # JSONWebKeySet objects support index lookups:
        assert k.kid == jwks[k.kid].kid
    """
    keys: list[JSONWebKey] = pydantic.Field(
        default=[]
    )

    __index: dict[str, JSONWebKey] = pydantic.PrivateAttr(
        default_factory=dict
    )

    __thumbprints: dict[str, JSONWebKey] = pydantic.PrivateAttr(
        default_factory=dict
    )

    def add(self, key: JSONWebKey):
        """Add a :class:`JSONWebKey` to the set."""
        t = key.thumbprint('sha256')
        if key.kid and key.kid in self.__index:
            return
        if t in self.__thumbprints:
            return
        self.keys.append(key)
        self.__thumbprints[t] = key
        if key.kid:
            self.__index[key.kid] = key

    def algorithms(self, use: KeyUseType) -> set[JSONWebAlgorithm]:
        """Return a set of :class:`~aegisx.ext.jwa.JSONWebAlgorithm` instances
        that are compatible with any of the keys in this :class:`JSONWebKeySet`.
        """
        return set(itertools.chain(*[
            jwa.compatible(k, use=use) for k in self.keys
            if k.use in {None, use}
        ]))

    def dumps(self) -> str:
        """Dump the :class:`JSONWebKeySet` to a JSON string."""
        return self.model_dump_json(
            by_alias=True,
            exclude_computed_fields=True,
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )

    def encode(self, b64: bool = True) -> bytes:
        """Encode the :class:`JSONWebKeySet` for use as a JWE or JWS
        payload. Note that ``b64=False`` may only be used for JWS
        payloads.
        """
        return b64encode(self.dumps()) if b64 else str.encode(self.dumps(), 'utf-8')

    def is_empty(self) -> bool:
        """Return ``True`` if the :class:`JSONWebKeySet` does not contain
        any keys.
        """
        return len(self.keys) == 0

    def model_post_init(self, context: Any) -> None:
        self.__index = {x.kid: x for x in self.keys if x.kid}
        self.__thumbprints = {x.thumbprint('sha256'): x for x in self.keys}

    def select(
        self,
        header: Union['JOSEHeader', None] = None,
        alg: JSONWebAlgorithm | None = None
    ) -> set[JSONWebKey]:
        """Select keys from the :class:`JSONWebKeySet` based on the input
        parameters.
        """
        keys: set[JSONWebKey] = set()
        if header:
            if header.kid in self.__index:
                assert header.kid is not None
                keys.add(self[header.kid])
            else:
                keys.update(self.select(alg=header.alg))
        if isinstance(alg, JSONWebAlgorithm):
            for k in self.keys:
                if not alg.is_compatible(k):
                    continue
                keys.add(k)
        return keys

    def __getitem__(self, key: str):
        return self.__index.get(key) or self.__thumbprints[key]

    def __contains__(self, item: Any):
        if not isinstance(item, JSONWebKey):
            return False
        return any([
            item.thumbprint('sha256') in self.__thumbprints
        ])

    def __len__(self):
        return len(self.keys)