from typing import Literal


__all__: list[str] = ['JWSHeaderName']


JWSHeaderName = Literal[
    'alg','jku','jwk','kid','x5u','x5c','x5t','x5t#S256','typ','cty','crit',
    'b64'
]