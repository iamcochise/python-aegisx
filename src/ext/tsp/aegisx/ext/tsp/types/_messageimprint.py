from typing import Literal

from pyasn1_modules import rfc2459
from pyasn1.type.namedtype import NamedType
from pyasn1.type.namedtype import NamedTypes
from pyasn1.type.univ import ObjectIdentifier
from pyasn1.type.univ import OctetString
from pyasn1.type.univ import Sequence


class MessageImprint(Sequence):
    _hash_oids: dict[str, ObjectIdentifier] = {
        'sha256': ObjectIdentifier((2,16,840,1,101,3,4,2,1,)),
        'sha384': ObjectIdentifier((2,16,840,1,101,3,4,2,2,)),
        'sha512': ObjectIdentifier((2,16,840,1,101,3,4,2,3,))
    }

    componentType = NamedTypes(
        NamedType('hashAlgorithm', rfc2459.AlgorithmIdentifier()),
        NamedType('hashedMessage', OctetString())
    )

    @property
    def hash_algorithm(self) -> rfc2459.AlgorithmIdentifier:
        return self[0] # type: ignore

    @property
    def hashed_message(self) -> OctetString:
        return self[1] # type: ignore

    @classmethod
    def new(cls, alg: Literal['sha256', 'sha384', 'sha512'], digest: bytes):
        if alg not in cls._hash_oids:
            raise ValueError(f"Unknown hash algorithm: {alg}")
        self = cls()
        algorithm_id = rfc2459.AlgorithmIdentifier()
        algorithm_id.setComponentByPosition(0, self.get_digest_oid(alg)) # type: ignore
        self.setComponentByPosition(0, algorithm_id) # type: ignore
        self.setComponentByPosition(1, digest) # type: ignore
        return self

    def get_digest_oid(self, alg: str):
        return self._hash_oids[alg]
