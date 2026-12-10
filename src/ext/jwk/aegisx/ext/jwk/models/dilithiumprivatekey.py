from typing import Any

import pydantic
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from libcanonical.types import Base64

from aegisx.bases import Algorithm
from .dilithiumpublickey import DilithiumPublicKey


class DilithiumPrivateKey(DilithiumPublicKey):
    model_config = {
        'extra': 'forbid',
        'title': 'Dilithium Private Key'
    }

    priv: Base64 = pydantic.Field(
        default=...,
        title="Private key",
        max_length=32,
        min_length=32,
        description=(
            "The `priv` parameter contains the Bas64-encoded private key."
        )
    )

    def is_public(self) -> bool:
        return False

    def pem(self) -> bytes:
        return self.private_key().private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

    def private_key(self) -> Any:
        assert self.alg is not None
        alg = str(self.alg)
        match alg:
            case 'ML-DSA-44': return mldsa.MLDSA44PrivateKey.from_seed_bytes(self.priv)
            case 'ML-DSA-65': return mldsa.MLDSA65PrivateKey.from_seed_bytes(self.priv)
            case 'ML-DSA-87': return mldsa.MLDSA87PrivateKey.from_seed_bytes(self.priv)
            case _: raise NotImplementedError

    def sign(
        self,
        message: bytes,
        *,
        alg: Algorithm
    ) -> bytes:
        digest = self.private.sign(alg.preprocess_payload(message), *alg, context=b'')
        return alg.postprocess_signature(digest)