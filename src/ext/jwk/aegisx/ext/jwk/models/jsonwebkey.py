from typing import Union

import pydantic

from .edwardscurveprivatekey import EdwardsCurvePrivateKey
from .edwardscurvepublickey import EdwardsCurvePublicKey
from .ellipticcurveprivatekey import EllipticCurvePrivateKey
from .ellipticcurvepublickey import EllipticCurvePublicKey
from .rsaprivatekey import RSAPrivateKey
from .rsapublickey import RSAPublicKey


class JSONWebKey(
    pydantic.RootModel[
        Union[
            RSAPublicKey,
            RSAPrivateKey,
            EllipticCurvePublicKey,
            EllipticCurvePrivateKey,
            EdwardsCurvePublicKey,
            EdwardsCurvePrivateKey
        ]
    ]
):

    def is_elliptic_curve(self):
        return self.root.kty in {'EC', 'OKP'}

    def is_rsa(self):
        return self.root.kty == 'RSA'

    def __repr__(self):
        return f'JSONWebKey(kty={repr(self.root.kty)}, x5t_sha256={repr(self.root.thumbprint())})'