# AegisX - Extensible cryptography framework for Python 3.13+

**AegisX is a modern, extensible cryptography framework built for Python
3.13 and beyond. Designed with modularity, security, and developer ergonomics
in mind, AegisX provides a powerful foundation for building secure applications,
protocols, and systems. Whether you’re implementing custom encryption schemes,
managing keys, or integrating with existing crypto libraries, AegisX offers a
clean, pluggable architecture that adapts to your needs — without sacrificing
clarity or control.**

## Overview

The AegisX framework consists of the following packages:

| **Package**       | **Description**                                                                                           |
|-------------------|-----------------------------------------------------------------------------------------------------------|
| `aegisx.ext.jwk`  | [Provides an interface to generate JSON Web Keys (JWK).](src/ext/jwk/)                                    |
| `aegisx.ext.jwt`  | [Create, validate and inspect JSON Web Tokens (JWT).](src/ext/jwt/)                                       |
| `aegisx.ext.jose` | [JSON Web Signature (JWS) and JSON Web Encryption.](src/ext/jose/)                                        |

## Getting started

The AegisX codebase is organized for clarity and modularity. The core
functionality of the framework resides in ``./src/main``, housing the primary
interfaces and logic that power AegisX. Extension packages — including
support for higher-level protocols and additional features — are located
in `./src/ext`, while pluggable cryptographic backend implementations live
in `./src/backends`, allowing for flexible integration with various
crypto providers.

A Docker container holding all packages and their dependencies may be used
to quickly explore the functionalities of `aegisx`:

```bash
docker run --rm -it cochise/python-aegisx:playground
```

To set up a local development environment for all components, run the
following command in the terminal of your choice:

```
make
```

## Documentation

[For further information head over to the documention.](https://docs.webidentityapis.com/lib/python-aegisx/latest/)