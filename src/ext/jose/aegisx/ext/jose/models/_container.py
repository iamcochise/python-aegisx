import pydantic

from libcanonical.types import Base64


class Container:
    payload: bytes = pydantic.Field(
        default_factory=Base64
    )

    def is_detached(self) -> bool:
        """Return ``True`` if the signature is detached from its
        payload.
        """
        return not bool(self.payload)