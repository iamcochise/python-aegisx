import pydantic
import pytest
from libcanonical.types import Base64
from libcanonical.types import EmailAddress
from libcanonical.utils.encoding import b64encode
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPrivateKeyTypes
from cryptography import x509

from aegisx.x509.utils import create_certificate
from aegisx.ext import jwk
from aegisx.ext.jwk.models import JSONWebKey


def test_parse_jwk_x5c(
    x509_selfsigned_crt: bytes,
    x509_selfsigned_key: JSONWebKey
):
    x509_selfsigned_key.root.model_validate({
        **x509_selfsigned_key.model_dump(by_alias=True),
        'x5c': [x509_selfsigned_crt]
    })


def test_x5c_requires_at_least_one_item(
    x509_selfsigned_key: JSONWebKey
):
    with pytest.raises(pydantic.ValidationError):
        x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': []
        })


def test_symmetric_key_can_not_have_x5c(x509_selfsigned_crt: bytes):
    k = jwk.symmetric(32, use='sig')
    with pytest.raises(pydantic.ValidationError):
        k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt]
        })


def test_public_key_must_match_x5c_leaf(x509_selfsigned_crt: bytes):
    k = jwk.ec()
    with pytest.raises(pydantic.ValidationError):
        k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt]
        })


def test_parse_jwk_x5c_must_match_x5t(
    x509_selfsigned_crt: bytes,
    x509_selfsigned_key: JSONWebKey
):
    k = x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt],
    })
    assert k.x5c
    x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt],
            'x5t': b64encode(k.x5c[0].thumbprint('sha1'), encoder=str)
    })
    with pytest.raises(pydantic.ValidationError):
        x509_selfsigned_key.root.model_validate({
                **x509_selfsigned_key.model_dump(by_alias=True),
                'x5c': [x509_selfsigned_crt],
                'x5t': Base64(b'0' * 20) # SHA-1 length is enforced
        })


def test_parse_jwk_x5c_must_match_x5t_sha256(
    x509_selfsigned_crt: bytes,
    x509_selfsigned_key: JSONWebKey
):
    k = x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt],
    })
    assert k.x5c
    x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt],
            'x5t#S256': b64encode(k.x5c[0].thumbprint('sha256'), encoder=str)
    })
    with pytest.raises(pydantic.ValidationError):
        x509_selfsigned_key.root.model_validate({
                **x509_selfsigned_key.model_dump(by_alias=True),
                'x5c': [x509_selfsigned_crt],
                'x5t#S256': Base64(b'0' * 32) # SHA-256 length is enforced
        })


def test_selfsigned(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)
    _, crt = create_certificate('selfsigned', k=sk, encoding='PEM')
    k = k.model_validate({
        **k.model_dump(by_alias=True),
        'x5c': [crt]
    })

def test_valid_chain(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'keyCertSign'}
    )
    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=root,
        issuer_key=rk,
        encoding='PEM'
    )

    k = k.model_validate({
        **k.model_dump(by_alias=True),
        'x5c': [subject, root]
    })


def test_valid_chain_intermediates(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'keyCertSign'}
    )
    ik1, intermediate1 = create_certificate(
        'intermediate 1',
        ca=True,
        issuer=root,
        issuer_key=rk,
        key_usage={'keyCertSign'}
    )

    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=intermediate1,
        issuer_key=ik1
    )

    k = k.model_validate({
        **k.model_dump(by_alias=True),
        'x5c': [subject, intermediate1, root]
    })

def test_invalid_chain_pathlen_exceeded_from_root(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'keyCertSign'},
        pathlen=0
    )

    ik1, intermediate1 = create_certificate(
        'intermediate 1',
        issuer=root,
        ca=True,
        issuer_key=rk,
        key_usage={'keyCertSign'}
    )

    _, subject = create_certificate(
        'subject',
        k=ik1,
        issuer=intermediate1,
        issuer_key=ik1,
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, intermediate1, root]
        })


def test_invalid_chain_pathlen_exceeded_from_intermediate(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'keyCertSign'}
    )

    ik1, intermediate1 = create_certificate(
        'intermediate 1',
        issuer=root,
        ca=True,
        issuer_key=rk,
        key_usage={'keyCertSign'},
        pathlen=0
    )

    ik2, intermediate2 = create_certificate(
        'intermediate 2',
        ca=True,
        issuer=intermediate1,
        issuer_key=ik1,
        key_usage={'keyCertSign'}
    )

    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=intermediate2,
        issuer_key=ik2,
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, intermediate2, intermediate1, root]
        })


def test_duplicate_selfsigned(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)
    _, crt = create_certificate('selfsigned', k=sk, encoding='PEM')
    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [crt, crt]
        })


def test_duplicate_intermediates(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'keyCertSign'}
    )
    ik1, intermediate1 = create_certificate(
        'intermediate 1',
        ca=True,
        issuer=root,
        issuer_key=rk,
        key_usage={'keyCertSign'}
    )

    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=intermediate1,
        issuer_key=ik1
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, intermediate1, intermediate1, root]
        })


def test_no_basic_constraints_rejected(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=False,
        key_usage={'keyCertSign'}
    )
    try:
        root.extensions.get_extension_for_oid(x509.BasicConstraints.oid)
        pytest.fail("Issuer must not have the BasicConstraints extension.")
    except x509.ExtensionNotFound:
        pass
    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=root,
        issuer_key=rk,
        encoding='PEM'
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, root]
        })


def test_basic_constraints_must_set_ca_true(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=False,
        force_basic_constraints=True,
        key_usage={'keyCertSign'}
    )
    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=root,
        issuer_key=rk,
        encoding='PEM'
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, root]
        })


def test_basic_constraints_must_be_critical(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'keyCertSign'},
        basic_constraints_critical=False,
    )
    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=root,
        issuer_key=rk,
        encoding='PEM'
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, root]
        })


def test_no_key_usage_rejected(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
    )
    try:
        root.extensions.get_extension_for_oid(x509.KeyUsage.oid)
        pytest.fail("Issuer must not have the KeyUsage extension.")
    except x509.ExtensionNotFound:
        pass
    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=root,
        issuer_key=rk,
        encoding='PEM'
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, root]
        })


def test_key_usage_must_be_critical(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'keyCertSign'},
        key_usage_critical=False,
    )
    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=root,
        issuer_key=rk,
        encoding='PEM'
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, root]
        })


def test_key_usage_must_set_key_cert_sign(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'contentCommitment'}
    )
    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=root,
        issuer_key=rk,
        encoding='PEM'
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, root]
        })


def test_interrupted_chain_is_rejected(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)

    rk, root = create_certificate(
        'issuer',
        ca=True,
        key_usage={'keyCertSign'}
    )

    ik1, intermediate1 = create_certificate(
        'intermediate 1',
        issuer=root,
        ca=True,
        issuer_key=rk,
        key_usage={'keyCertSign'},
        pathlen=0
    )

    _, malicious1 = create_certificate(
        'malicious 2',
        ca=True,
        key_usage={'keyCertSign'}
    )

    _, subject = create_certificate(
        'subject',
        k=sk,
        issuer=intermediate1,
        issuer_key=ik1,
    )

    with pytest.raises(pydantic.ValidationError):
        k = k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [subject, malicious1, intermediate1, root]
        })


def test_email_from_subject(k: JSONWebKey):
    sk = k.private_key()
    email = 'alice@acme.example'
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)
    _, crt = create_certificate('selfsigned', k=sk, encoding='PEM', email=email)
    k = k.model_validate({
        **k.model_dump(by_alias=True),
        'x5c': [crt]
    })
    assert k.email == email


def test_email_from_altname(k: JSONWebKey):
    sk = k.private_key()
    email = 'alice@acme.example'
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)
    _, crt = create_certificate('selfsigned', k=sk, encoding='PEM', altnames=[EmailAddress(email)])
    k = k.model_validate({
        **k.model_dump(by_alias=True),
        'x5c': [crt]
    })
    assert k.email == email


def test_email_is_none_if_not_in_subject(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)
    _, crt = create_certificate('selfsigned', k=sk, encoding='PEM')
    k = k.model_validate({
        **k.model_dump(by_alias=True),
        'x5c': [crt]
    })
    assert k.email == None




def test_email_san_is_preferred(k: JSONWebKey):
    sk = k.private_key()
    assert isinstance(sk, CertificateIssuerPrivateKeyTypes)
    _, crt = create_certificate(
        'selfsigned',
        k=sk,
        email='alice@acme.example',
        encoding='PEM',
        altnames=[EmailAddress('bob@acme.example')]
    )
    k = k.model_validate({
        **k.model_dump(by_alias=True),
        'x5c': [crt]
    })
    assert k.email == 'bob@acme.example'