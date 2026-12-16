import functools
import json
from typing import cast
from typing import Any

from libcanonical.types import Base64
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey


__all__: list[str] = ['KeyParser']


class KeyParser:
    """Implements an interface to convert :mod:`cryptography` key
    objects, and those of other supported packages, to a JSON Web
    Key (JWK).
    """

    @functools.singledispatchmethod
    def parse(self, k: Any) -> dict[str, Any] | None: # pragma: no cover
        return None

    @parse.register
    def parse_str(self, k: str):
        if (k := str.strip(k)).startswith('{'):
            # JSON:
            return json.loads(k)
        else:
            # Assume PEM
            return self._parse_pem(k.encode())

    @parse.register
    def _parse_pem(self, k: bytes):
        delimiter = k.split(b'\n')[0].strip()
        match delimiter:
            case b'-----BEGIN PUBLIC KEY-----':
                p = self.parse(load_pem_public_key(k))
            case b'-----BEGIN PRIVATE KEY-----':
                p = self.parse(load_pem_private_key(k, password=None))
            case _: # pragma: no cover
                p = None
        return p

    @parse.register
    def _parse_ec_public(self, k: EllipticCurvePublicKey):
        p = k.public_numbers()
        return cast(dict[str, Any], {
            'kty': 'EC',
            'crv': p.curve,
            'x': p.x,
            'y': p.y
        })

    @parse.register
    def _parse_ec_private(self, k: EllipticCurvePrivateKey):
        p = k.private_numbers()
        return cast(dict[str, Any], {
            'kty': 'EC',
            'crv': p.public_numbers.curve,
            'x': p.public_numbers.x,
            'y': p.public_numbers.y,
            'd': p.private_value
        })

    def _parse_ed_public(
        self,
        k: Ed448PublicKey | Ed25519PublicKey | X448PublicKey | X25519PublicKey,
        crv :str
    ):
        return cast(dict[str, Any], {
            'kty': 'OKP',
            'crv': crv,
            'x': Base64(k.public_bytes_raw()),
        })

    def _parse_ed_private(
        self,
        k: Ed448PrivateKey | Ed25519PrivateKey | X448PrivateKey | X25519PrivateKey,
        crv: str
    ):
        return cast(dict[str, Any], {
            'kty': 'OKP',
            'crv': crv,
            'x': Base64(k.public_key().public_bytes_raw()),
            'd': Base64(k.private_bytes_raw()),
        })

    @parse.register
    def _parse_ed448_private(self, k: Ed448PrivateKey):
        return self._parse_ed_private(k, crv='Ed448')

    @parse.register
    def _parse_ed448_public(self, k: Ed448PublicKey):
        return self._parse_ed_public(k, crv='Ed448')

    @parse.register
    def _parse_ed25519_private(self, k: Ed25519PrivateKey):
        return self._parse_ed_private(k, crv='Ed25519')

    @parse.register
    def _parse_ed25519_public(self, k: Ed25519PublicKey):
        return self._parse_ed_public(k, crv='Ed25519')

    @parse.register
    def _parse_x448_private(self, k: X448PrivateKey):
        return self._parse_ed_private(k, crv='X448')

    @parse.register
    def _parse_x448_public(self, k: X448PublicKey):
        return self._parse_ed_public(k, crv='X448')

    @parse.register
    def _parse_x25519_private(self, k: X25519PrivateKey):
        return self._parse_ed_private(k, crv='X25519')

    @parse.register
    def _parse_x25519_public(self, k: X25519PublicKey):
        return self._parse_ed_public(k, crv='X25519')

    @parse.register
    def _parse_mldsa44_private(self, k: MLDSA44PrivateKey):
        return self._parse_mldsa_private(k, alg='ML-DSA-44')

    @parse.register
    def _parse_mldsa44_public(self, k: MLDSA44PublicKey):
        return self._parse_mldsa_public(k, alg='ML-DSA-44')

    @parse.register
    def _parse_mldsa65_private(self, k: MLDSA65PrivateKey):
        return self._parse_mldsa_private(k, alg='ML-DSA-65')

    @parse.register
    def _parse_mldsa65_public(self, k: MLDSA65PublicKey):
        return self._parse_mldsa_public(k, alg='ML-DSA-65')

    @parse.register
    def _parse_mldsa87_private(self, k: MLDSA87PrivateKey):
        return self._parse_mldsa_private(k, alg='ML-DSA-87')

    @parse.register
    def _parse_mldsa87_public(self, k: MLDSA87PublicKey):
        return self._parse_mldsa_public(k, alg='ML-DSA-87')

    @parse.register
    def _parse_mlkem768_private(self, k: MLKEM768PrivateKey):
        return self._parse_mlkem_private(k)

    @parse.register
    def _parse_mlkem768_public(self, k: MLKEM768PublicKey):
        return self._parse_mlkem_public(k)

    @parse.register
    def _parse_mlkem1024_private(self, k: MLKEM1024PrivateKey):
        return self._parse_mlkem_private(k)

    @parse.register
    def _parse_mlkem1024_public(self, k: MLKEM1024PublicKey):
        return self._parse_mlkem_public(k)

    def _parse_mldsa_private(
        self,
        k: MLDSA44PrivateKey | MLDSA65PrivateKey | MLDSA87PrivateKey,
        alg: str
    ) -> dict[str, Any]:
        return cast(dict[str, Any], {
            'kty': 'AKP',
            'alg': alg,
            'priv': Base64(k.private_bytes_raw()),
            'pub': Base64(k.public_key().public_bytes_raw())
        })

    def _parse_mldsa_public(
        self,
        k: MLDSA44PublicKey | MLDSA65PublicKey | MLDSA87PublicKey,
        alg: str
    ) -> dict[str, Any]:
        return cast(dict[str, Any], {
            'kty': 'AKP',
            'alg': alg,
            'pub': Base64(k.public_bytes_raw())
        })

    def _parse_mlkem_private(
        self,
        k: MLKEM768PrivateKey | MLKEM1024PrivateKey
    ) -> dict[str, Any]:
        return cast(dict[str, Any], {
            'kty': 'AKP',
            'priv': Base64(k.private_bytes_raw()),
            'pub': Base64(k.public_key().public_bytes_raw())
        })


    def _parse_mlkem_public(
        self,
        k: MLKEM768PublicKey | MLKEM1024PublicKey
    ) -> dict[str, Any]:
        return cast(dict[str, Any], {
            'kty': 'AKP',
            'pub': Base64(k.public_bytes_raw())
        })


    @parse.register
    def _parse_rsa_public(self, k: RSAPublicKey):
        p = k.public_numbers()
        return cast(dict[str, Any], {
            'kty': 'RSA',
            'e': p.e,
            'n': p.n
        })

    @parse.register
    def _parse_rsa_private(self, k: RSAPrivateKey):
        p = k.private_numbers()
        return cast(dict[str, Any], {
            'kty': 'RSA',
            'e': p.public_numbers.e,
            'n': p.public_numbers.n,
            'd': p.d,
            'p': p.p,
            'q': p.q,
            'dp': p.dmp1,
            'dq': p.dmq1,
            'qi': p.iqmp,
        })