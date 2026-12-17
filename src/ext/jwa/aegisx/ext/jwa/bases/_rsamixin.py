from typing import Literal
from typing import TypeAlias

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


class RSAMixin:
    DigestModLiteral: TypeAlias = Literal['sha1', 'sha256', 'sha384', 'sha512', 'none']
    PaddingLiteral: TypeAlias = Literal['PKCSv1.5', 'PSS', 'OAEP']
    _digestmod: DigestModLiteral = 'none'
    _padding: PaddingLiteral
    __key_types__: set[str] = {'RSA'}

    def padding(self) -> padding.AsymmetricPadding:
        match self._padding:
            case 'PSS':
                a = self.get_digest_algorithm()
                assert a is not None
                p = padding.PSS(
                    mgf=padding.MGF1(a),
                    salt_length=a.digest_size
                )
            case 'PKCSv1.5':
                p = padding.PKCS1v15()
            case 'OAEP':
                a = self.get_digest_algorithm()
                assert a is not None
                p = padding.OAEP(
                    mgf=padding.MGF1(algorithm=a),
                    algorithm=a,
                    label=None
                )
        return p