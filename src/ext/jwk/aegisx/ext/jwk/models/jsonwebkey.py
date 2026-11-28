from typing import Union

import pydantic

from .rsaprivatekey import RSAPrivateKey
from .rsapublickey import RSAPublicKey


class JSONWebKey(
    pydantic.RootModel[
        Union[
            RSAPublicKey,
            RSAPrivateKey
        ]
    ]
):

    @property
    def kty(self):
        return self.root.kty