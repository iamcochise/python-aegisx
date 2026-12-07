import functools
from typing import cast
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey


class KeyParser:
    """Implements an interface to convert :mod:`cryptography` key
    objects, and those of other supported packages, to a JSON Web
    Key (JWK).
    """

    @functools.singledispatchmethod
    def parse(self, k: Any) -> dict[str, Any] | None: # pragma: no cover
        return None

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