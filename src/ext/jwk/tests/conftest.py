import base64
import datetime

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

from aegisx.ext import jwk
from aegisx.ext.jwk.models import JSONWebKey
from aegisx.ext.jwk.testing.fixtures import *


@pytest.fixture
def k() -> JSONWebKey:
    return jwk.rsa(2048)


@pytest.fixture(scope='session')
def x509_selfsigned_crt(x509_selfsigned_key: JSONWebKey) -> str:
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Zuid-Holland"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Den Haag"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme Corp"),
    ])
    crt = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        x509_selfsigned_key.root.public_key() # type: ignore
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        # Our certificate will be valid for 10 days
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=10)
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName("localhost")]),
        critical=False,
    # Sign our certificate with our private key
    ).sign(x509_selfsigned_key.root.private_key(), hashes.SHA256()) # type: ignore
    return base64.b64encode(crt.public_bytes(serialization.Encoding.DER)).decode()


@pytest.fixture(scope='session')
def x509_selfsigned_key():
    return jwk.ec()