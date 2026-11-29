import pydantic
from libcanonical.types import Base64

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