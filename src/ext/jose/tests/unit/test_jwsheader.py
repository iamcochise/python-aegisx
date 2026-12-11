import base64
import datetime
import json
from typing import Any

import pydantic
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa
from cryptography.x509.oid import NameOID
from libcanonical.types import Base64
from libcanonical.types import HTTPSResourceLocator
from libcanonical.utils.encoding import b64decode
from pydantic import ValidationError

from aegisx.types import X509Certificate
from aegisx.ext import jwk
from aegisx.ext.jose.models import JWSHeader
from aegisx.ext.jose.models import JWSProtectedHeader
from aegisx.ext.jose.models import JOSEValidationContext


def _generate_self_signed_der_cert() -> bytes:
    key = crypto_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'test.example.com')
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_jws_header_defaults():
    header = JWSHeader.model_validate({})

    assert header.alg is None
    assert header.jku is None
    assert header.jwk is None
    assert header.kid is None
    assert header.x5u is None
    assert header.x5c is None
    assert header.x5t is None
    assert header.x5t_s256 is None
    assert header.typ is None
    assert header.cty is None
    assert header.crit is None
    assert header.model_fields_set == set()


def test_jws_header_all_fields_and_alias():
    key = jwk.rsa(length=2048, use='sig', kid='key-1')
    cert_der = _generate_self_signed_der_cert()
    cert_b64 = base64.b64encode(cert_der).decode('ascii')
    sha1_bytes = b'\x01' * 20
    sha256_bytes = b'\x02' * 32

    header = JWSProtectedHeader.model_validate({
        'alg': 'RS256',
        'jku': 'https://example.com/.well-known/jwks.json',
        'jwk': key.model_dump(exclude_none=True),
        'kid': 'key-1',
        'x5u': 'https://example.com/cert.pem',
        'x5c': [cert_b64],
        'x5t': Base64.b64encode(sha1_bytes),
        'x5t#S256': Base64.b64encode(sha256_bytes),
        'typ': 'JWT',
        'cty': 'application/json',
        'crit': ['foo', 'bar'],
        'foo': 1,
        'bar': 2
    })

    assert str(header.alg) == 'RS256'
    assert isinstance(header.jku, HTTPSResourceLocator)
    assert header.jwk == key
    assert header.kid == 'key-1'
    assert isinstance(header.x5u, HTTPSResourceLocator)
    assert header.x5c is not None
    assert len(header.x5c) == 1
    assert isinstance(header.x5c[0], X509Certificate)
    assert header.x5t is not None
    assert bytes(header.x5t) == sha1_bytes
    assert header.x5t_s256 is not None
    assert bytes(header.x5t_s256) == sha256_bytes
    assert header.typ == 'JWT'
    assert header.cty == 'application/json'
    assert header.crit == {'foo', 'bar'}


def test_validate_critical_claims_paths():
    assert JWSProtectedHeader.model_validate({'crit': None}).crit is None

    valid = JWSProtectedHeader.model_validate({'alg': 'RS256', 'typ': 'JWT', 'crit': ['foo'], 'foo': 1})
    assert valid.crit == {'foo'}

    with pytest.raises(ValidationError, match="Unsupported header parameter.*"):
        JWSProtectedHeader.model_validate({'crit': ['unknown']})

    with pytest.raises(ValidationError, match='The "crit" claim in a JOSE header must not contain standard claims.'):
        JWSProtectedHeader.model_validate({'alg': 'RS256', 'crit': ['alg', 'kid']})

    with pytest.raises(ValidationError, match="Unsupported header parameter.*"):
        JWSProtectedHeader.model_validate({'crit': ['z_ext', 'a_ext']})


def test_is_disjoint():
    empty_a = JWSHeader.model_validate({})
    empty_b = JWSHeader.model_validate({})
    assert empty_a.is_disjoint(empty_b) is True

    protected = JWSHeader.model_validate({'alg': 'RS256', 'typ': 'JWT'})
    unprotected = JWSHeader.model_validate({'kid': 'key-1', 'cty': 'application/json'})
    assert protected.is_disjoint(unprotected) is True
    assert unprotected.is_disjoint(protected) is True

    overlapping = JWSHeader.model_validate({'kid': 'key-2', 'cty': 'text/plain'})
    assert unprotected.is_disjoint(overlapping) is False
    assert overlapping.is_disjoint(unprotected) is False

    explicit_none = JWSHeader.model_validate({'kid': None})
    assert unprotected.is_disjoint(explicit_none) is False


def test_encode():
    empty_encoded = JWSProtectedHeader.model_validate({}).encode()
    assert isinstance(empty_encoded, bytes)
    assert json.loads(b64decode(empty_encoded)) == {}

    header = JWSProtectedHeader.model_validate({
        'alg': 'RS256',
        'kid': 'key-1',
        'typ': 'JWT',
        'cty': 'application/json',
        'crit': ['foo'],
        'foo': 1
    })
    encoded = header.encode()
    assert isinstance(encoded, bytes)
    decoded = json.loads(b64decode(encoded).decode('utf-8'))
    assert decoded == {
        'alg': 'RS256',
        'kid': 'key-1',
        'typ': 'jwt',
        'cty': 'json',
        'crit': ['foo'],
        'foo': 1
    }

    explicit_none_header = JWSHeader.model_validate({'alg': 'RS256', 'kid': None})
    decoded_explicit_none = json.loads(b64decode(explicit_none_header.encode()).decode('utf-8'))
    assert decoded_explicit_none == {'alg': 'RS256'}


@pytest.mark.parametrize(
    'invalid_input',
    [
        'not-a-dict',
        123,
        None,
        ['alg'],
        {'alg': 'INVALID_ALG'},
        {'alg': 123},
        {'jku': 'http://example.com/jwks.json'},
        {'jku': 'not-a-url'},
        {'jwk': {'kty': 'UNKNOWN'}},
        {'jwk': 'not-a-jwk'},
        {'kid': 123},
        {'x5u': 'http://example.com/cert.pem'},
        {'x5u': 'not-a-url'},
        {'x5c': ['not-a-certificate']},
        {'x5c': 'not-a-list'},
        {'x5t': 'a'},
        {'x5t': ['invalid']},
        {'x5t#S256': 'Zm9vY'},
        {'x5t#S256': ['invalid']},
        {'typ': 123},
        {'cty': 123},
        {'crit': 123},
        {'crit': [123]},
        {'crit': ['unknown']},
        {'alg': 'RS256', 'crit': ['alg', 'kid']},
        {'crit': []} # Producers MUST NOT use the empty list "[]" as the "crit" value.
    ]
)
def test_jws_header_invalid_input(invalid_input: Any):
    with pytest.raises(ValidationError):
        JWSProtectedHeader.model_validate(invalid_input)


def test_b64_true_sets_crit():
    header = JWSProtectedHeader(b64=False, crit={'b64'})
    claims = header.model_dump(exclude_defaults=True, exclude_none=True)
    assert 'crit' in claims
    assert 'b64' in claims['crit']


def test_extra_is_in_crit():
    header = JWSProtectedHeader.model_validate({'foo': 1, 'crit': ['foo']})
    assert header.model_extra is not None
    assert 'foo' in header.model_extra

    # Ensure that all extras are in crit.
    header.model_extra['bar'] = 2
    d = header.model_dump()
    assert d.get('crit')
    assert isinstance(d['crit'], list)
    assert 'bar' in d['crit']


def test_extra_is_rejected_if_not_listed_as_crit():
    with pytest.raises(pydantic.ValidationError):
        JWSProtectedHeader.model_validate({'foo': 1})


def test_subclass_adds_crit():
    ctx = JOSEValidationContext(action='create')

    class JOSEHeaderSubtype(JWSProtectedHeader):
        foo: int

    h = JOSEHeaderSubtype\
        .model_validate({'foo': 1}, context=ctx)
    a = h.model_dump(exclude_none=True)
    assert h.crit, h.crit
    assert 'crit' in a
    assert isinstance(a['crit'], list)
    assert 'foo' in a['crit']


@pytest.mark.parametrize("param", [
    "alg", 'jku','jwk','kid','x5u','x5c','x5t','x5t#S256','typ','cty',
    'crit',
])
def test_crit_can_not_contain_standard_parameter(param: str):
    with pytest.raises(pydantic.ValidationError):
        JWSHeader(crit={param})