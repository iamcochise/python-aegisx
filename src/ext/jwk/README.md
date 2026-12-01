# `aegisx.ext.jwk` — JSON Web Keys (JWK)

The `aegisx.ext.jwk` package provides an interface for generating, validating,
and serializing JSON Web Keys (JWKs), along with supporting utilities.

## Overview

To run the examples below in the Docker-based playground, execute:

```bash
docker run --rm -it cochise/python-aegisx:playground
```

Generate and serialize an elliptic-curve JWK:

```python
from aegisx.ext import jwk

k = jwk.ec('P-256')
print(k.dumps(indent=2))
```

## Installation

Install `aegisx.ext.jwk` using `pip`:

```bash
pip install 'git+https://github.com/iamcochise/python-aegisx.git@mainline#subdirectory=src/ext/jwk'
```

## Deviations

The `aegisx.ext.jwk` package deviates from the standard with regards to the following:

- A JSON Web Key (JWK) object may include a non-standard `tsa` parameter.
  The `tsa` value is a two-dimensional JSON array of string arrays
  (`string[][]`), where each inner array contains at least one string. The
  first string in each inner array is a standard Base64-encoded (RFC 4648
  Section 4, not base64url-encoded) DER-encoded RFC 3161 Time-Stamp Token
  (TST) whose `messageImprint` is the SHA-256 digest of the canonical
  RFC 7638 JWK JSON object. Any subsequent strings in the inner array are
  standard Base64-encoded (RFC 4648 Section 4) DER-encoded PKIX (RFC 5280)
  X.509 certificates forming the TSA's certificate chain used to verify the
  Time-Stamp Token (with each subsequent certificate certifying the
  preceding one). If the `tsa` claim contains multiple TSTs, they MUST NOT
  be issued by CAs in the same security domain.
- RFC 7517 (Section 4.3) states that the `use` and `key_ops` parameters
  SHOULD NOT be used together, and that if both are used, the information
  they convey MUST be consistent. This implementation permits both
  parameters to be present simultaneously, requires them to be consistent,
  and gives precedence to the more specific `key_ops` parameter.
- While RFC 7517 (Section 4.3) permits combining unrelated operations in
  `key_ops` (only stating that multiple unrelated operations SHOULD NOT be
  specified), this implementation requires that signing and encryption
  operations MUST NOT be mixed in `key_ops`, unless validation is
  performed in `'lax'` mode.
- RFC 7517 (Section 4.4) does not explicitly require the `alg` parameter to
  be consistent with `use` or `key_ops`. However, in this implementation, if
  the `alg` parameter is present, it MUST be compatible with both `use` and
  `key_ops`. This also applies to the `kty` and `crv` parameters.