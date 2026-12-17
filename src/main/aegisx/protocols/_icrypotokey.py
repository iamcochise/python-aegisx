from typing import Protocol


class ICryptoKey(Protocol):
    """Specifies the interface for key-like objects. This interface
    is used by cryptographic backends to determine where the key
    is and what kind of operations they support.
    """

    #: Used by opaque keys to identify the (remote) key resource, such
    #: as a cloud HSM resource.
    @property
    def name(self) -> str | None: ...

    def can_sign(self) -> bool:
        """Return ``True`` if the key has signing capability."""
        ...

    def is_private(self) -> bool:
        """Return ``True`` if the key is a private key from an
        asymmetric keypair.
        """
        ...

    def is_symmetric(self) -> bool:
        """Return ``True`` if the key is symmetric."""
        ...

    def is_opaque(self) -> bool:
        """Return ``True`` if the key is opaque and the key material
        is not locally known (or obscured).
        """
        ...