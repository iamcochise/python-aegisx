from typing import Union

import pydantic

from aegisx.ext.jwa import JSONWebAlgorithm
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
    __module__: str = 'aegisx.ext.jwk'

    @property
    def alg(self):
        """Return the ``alg`` (algorithm) claim of the JWK."""
        return self.root.alg

    @property
    def crv(self):
        """The ``crv`` (curve) claim if present, otherwise ``None``."""
        return getattr(self.root, 'crv', None)

    @property
    def key_ops(self):
        """The ``key_ops`` (key operations) claim of the JWK."""
        return self.root.key_ops

    @property
    def kid(self):
        """The ``kid`` (key ID) claim of the JWK."""
        return self.root.kid

    @property
    def kty(self):
        """The ``kty`` (key type) claim of the JWK."""
        return self.root.kty

    @property
    def use(self):
        """The ``use`` (public key use) claim of the JWK."""
        return self.root.use

    # TODO: also add a check for the alg claim.
    def can_encrypt(self) -> bool:
        """Return ``True`` if the key is permitted for encryption or key unwrapping."""
        return any([
            self.root.use == 'enc',
            self.root.key_ops and bool(self.root.key_ops & {'encrypt', 'unwrapKey'}),
            not any([self.root.use, self.root.key_ops, self.root.alg])
        ])

    def can_sign(self) -> bool:
        """Return ``True`` if the key is permitted for signing."""
        return any([
            self.root.use == 'sig',
            self.root.key_ops and bool(self.root.key_ops & {'sign'}),
            not any([self.root.use, self.root.key_ops, self.root.alg])
        ])

    def dumps(self, indent: int | None = None):
        """Serialize the :class:`JSONWebKey` to a JSON string, omitting ``None``
        fields and the model defaults.
        """
        return self.model_dump_json(
            indent=indent,
            exclude_none=True,
            exclude_defaults=True
        )

    def is_elliptic_curve(self):
        """Return ``True`` if the key type is ``'EC'`` or ``'OKP'``."""
        return self.root.kty in {'EC', 'OKP'}

    def is_rsa(self):
        """Return ``True`` if the key type is ``'RSA'``."""
        return self.root.kty == 'RSA'

    def is_symmetric(self):
        """Return ``True`` if the key type is ``'oct'``."""
        return self.root.kty == 'oct'

    def verify(
        self,
        signature: bytes,
        payload: bytes,
        *,
        alg: JSONWebAlgorithm | None = None
    ):
        """Verifies that ``signature`` is valid for the given ``payload`` and
        this :class:`JSONWebKey`.
        """
        if not (alg := alg or self.alg):
            raise ValueError(
                f'Neither the JWK specified a signature algorithm or the '
                '``alg`` parameter was used to provide one.'
            )
        return self.root.verify(signature, payload, alg=alg)

    def __repr__(self):
        return f'JSONWebKey(kty={repr(self.root.kty)}, x5t_sha256={repr(self.root.thumbprint())})'