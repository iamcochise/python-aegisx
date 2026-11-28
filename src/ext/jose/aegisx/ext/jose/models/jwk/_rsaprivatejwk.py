from aegisx.core.crypto import Algorithm
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateNumbers
from libcanonical.types import Base64

from ._rsapublicjwk import RSAPublicJWK


class RSAPrivateJWK(RSAPublicJWK):
    model_config = {
        'title': 'RSA Private Key'
    }

    d: Base64
    p: Base64
    q: Base64
    dp: Base64
    dq: Base64
    qi: Base64

    @property
    def private_numbers(self) -> RSAPrivateNumbers:
        return RSAPrivateNumbers(
            public_numbers=self.public_numbers,
            d=int(self.d),
            p=int(self.p),
            q=int(self.q),
            dmp1=int(self.dp),
            dmq1=int(self.dq),
            iqmp=int(self.qi)
        )

    @property
    def private_key(self):
        return self.private_numbers.private_key()

    @classmethod
    def generate(
        cls,
        alg: Algorithm | str | None = None,
        length: int = 4096,
        exponent: int = 65537
    ):
        if alg is not None and isinstance(alg, str):
            alg = Algorithm.model_validate(alg)
        k = generate_private_key(public_exponent=exponent, key_size=length)
        p = k.private_numbers()
        return cls.model_validate({
            'kty': 'RSA',
            'alg': alg,
            'n': p.public_numbers.n,
            'e': p.public_numbers.e,
            'd': p.d,
            'p': p.p,
            'q': p.q,
            'dp': p.dmp1,
            'dq': p.dmq1,
            'qi': p.iqmp,
        })