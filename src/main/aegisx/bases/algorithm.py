from abc import ABC
from typing import Any

from cryptography.hazmat.primitives import hashes

class Algorithm(ABC):

    def can_sign(self):
        return False

    def get_args(self) -> list[Any]:
        raise NotImplementedError

    def get_hasher(self) -> hashes.Hash:
        raise NotImplementedError

    def __iter__(self):
        return iter(self.get_args())