

__all__: list[str] = [
    'CONTENT_ENCRYPTION_ALGORITHMS',
    'KEY_WRAPPING_ALGORITHMS',
    'SIGNING_ALGORITHMS'
]


CONTENT_ENCRYPTION_ALGORITHMS: list[str] = [
    'A128GCM',
    'A192GCM',
    'A256GCM',
    'A128CBC-HS256',
    'A192CBC-HS384',
    'A256CBC-HS512'
]


KEY_WRAPPING_ALGORITHMS: list[str] = [
    'RSA1_5',
    'RSA-OAEP',
    'RSA-OAEP-256',
    'RSA-OAEP-384',
    'RSA-OAEP-512',
    'A128KW',
    'A192KW',
    'A256KW',
    'A128GCMKW',
    'A192GCMKW',
    'A256GCMKW',
    #'PBES2-HS256+A128KW',
    #'PBES2-HS384+A192KW',
    #'PBES2-HS512+A256KW'
]


SIGNING_ALGORITHMS: list[str] = [
    'HS256',
    'HS384',
    'HS512',
    'RS256',
    'RS384',
    'RS512',
    'PS256',
    'PS384',
    'PS512',
    'ES256',
    'ES384',
    'ES512',
    'BS256',
    'BS384',
    'BS512',
    'Ed448',
    'Ed25519',
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
]