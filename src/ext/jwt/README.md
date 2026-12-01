# `aegisx.ext.jwt` — JSON Web Tokens (JWTs)

The `aegisx.ext.jwt` package implements functionality to create, validate and
inspect a JSON Web Token (JWT).

# Overview

To run the examples below in the Docker-based playground, execute:

```bash
docker run --rm -it cochise/python-aegisx:playground
```

Create a new `JSONWebToken` instance:
```python
from aegisx.ext import jwt

t = jwt.create({'iss': 'John Doe', 'sub': 'me'})
```