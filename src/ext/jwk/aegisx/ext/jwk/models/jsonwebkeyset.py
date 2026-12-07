from typing import Any

import pydantic

from .jsonwebkey import JSONWebKey


class JSONWebKeySet(pydantic.BaseModel):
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
        t = key.thumbprint('sha256')
        if key.kid and key.kid in self.__index:
            return
        if t in self.__thumbprints:
            return
        self.keys.append(key)
        self.__thumbprints[t] = key
        if key.kid:
            self.__index[key.kid] = key

    def model_post_init(self, context: Any) -> None:
        self.__index = {x.kid: x for x in self.keys if x.kid}
        self.__thumbprints = {x.thumbprint('sha256'): x for x in self.keys}

    def __getitem__(self, key: str):
        return self.__index.get(key) or self.__thumbprints[key]

    def __contains__(self, item: Any):
        if not isinstance(item, JSONWebKey):
            return False
        return item.thumbprint('sha256') in self.__thumbprints

    def __len__(self):
        return len(self.keys)