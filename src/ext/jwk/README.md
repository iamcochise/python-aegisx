# `aegisx.ext.jwk` — JSON Web Keys (JWK)

The `aegisx.ext.jwk` module provides a public interface to generate JSON
Web Keys (JWK) and various utilities to manage those keys.

# Overview

To run the example(s) below, you can use the Docker-based playground,
by running `docker run -it cochise/python-aegisx:playground` 

```
from aegisx.ext import jwk

k = jwk.ec('P-256K')

print(k.dumps(indent=2))
```

## Installation

Install `aegisx.ext.jwk` by running the following command in a Bash-like terminal:

```
pip install 'git+https://github.com/iamcochise/python-aegisx.git@mainline#subdirectory=src/ext/jwk&egg=aegisx.ext.jwk'
```