

class Container:
    payload: bytes | None

    def has_payload(self) -> bool:
        """Return ``True`` if there is a payload.
        """
        return self.payload is not None