from typing import Union

import pydantic

from .dilithiumpublickey import DilithiumPublicKey
from .dilithiumprivatekey import DilithiumPrivateKey
from .edwardscurveprivatekey import EdwardsCurvePrivateKey
from .edwardscurvepublickey import EdwardsCurvePublicKey
from .ellipticcurveprivatekey import EllipticCurvePrivateKey
from .ellipticcurvepublickey import EllipticCurvePublicKey
from .rsaprivatekey import RSAPrivateKey
from .rsapublickey import RSAPublicKey
from .symmetricencryptionkey import SymmetricEncryptionKey
from .symmetricsigningkey import SymmetricSigningKey


class JSONWebKey(
    pydantic.RootModel[
        Union[
            RSAPublicKey,
            RSAPrivateKey,
            EllipticCurvePublicKey,
            EllipticCurvePrivateKey,
            EdwardsCurvePublicKey,
            EdwardsCurvePrivateKey,
            SymmetricSigningKey,
            SymmetricEncryptionKey,
            DilithiumPublicKey,
            DilithiumPrivateKey
        ]
    ]
):
    # TODO: also add a check for the alg claim.
    def can_encrypt(self) -> bool:
        return any([
            self.root.use == 'enc',
            self.root.key_ops and bool(self.root.key_ops & {'encrypt', 'unwrapKey'}),
            not any([self.root.use, self.root.key_ops, self.root.alg])
        ])

    def can_sign(self) -> bool:
        return any([
            self.root.use == 'sig',
            self.root.key_ops and bool(self.root.key_ops & {'sign'}),
            not any([self.root.use, self.root.key_ops, self.root.alg]),
        ])

    def dumps(self, indent: int | None = None):
        return self.model_dump_json(
            indent=indent,
            exclude_none=True
        )

    def is_elliptic_curve(self):
        return self.root.kty in {'EC', 'OKP'}

    def is_rsa(self):
        return self.root.kty == 'RSA'

    def is_symmetric(self):
        return self.root.kty == 'oct'

    def __repr__(self):
        return f'JSONWebKey(kty={repr(self.root.kty)}, x5t_sha256={repr(self.root.thumbprint())})'