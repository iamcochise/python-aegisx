import pytest

from aegisx.ext import jwk
from aegisx.ext import jose


PAYLOAD      = b'$.02'
PAYLOAD_B64U = b'JC4wMg'


@pytest.fixture(scope='session')
def k():
    return jwk.parse({
      "kty":"oct",
      "k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
      "use": "sig",
    })


#@pytest.mark.parametrize("unencoded,result", [(False, PAYLOAD_B64U), (True, PAYLOAD)])
#def test_sign_raw_payload_compact(k: jwk.JSONWebKey, unencoded: bool, result: bytes):
#    # When using the JWS Compact Serialization, unencoded non-detached payloads using
#    # period ('.') characters would cause parsing errors; such payloads MUST NOT be
#    # used with the JWS Compact Serialization.
#    #with pytest.raises(ValueError):
#    #    jose.encode(k, PAYLOAD, alg='HS256', unencoded=unencoded)
#    #protected, *_ = t.split(b'.', 1)
#    #protected = jose.models.JWSProtectedHeader.model_validate(protected)
#    #match unencoded:
#    #    case True:
#    #        assert protected.b64 is False
#    #        assert protected.crit
#    #        assert 'b64' in protected.crit
#    #    case False:
#    #        assert protected.b64 is None
#    #        assert not protected.crit