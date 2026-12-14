from typing import Any

import pytest
from libcanonical.utils.encoding import b64decode_json

from aegisx.ext import jwk
from aegisx.ext import jose
from aegisx.ext.jwa import JSONWebAlgorithm


POLICY = jose.JOSEValidationPolicy.model_validate({
    'detached': 'allow',
    'jwk_alg_claim': 'optional',
    'min_signatures': 1,
    'min_verified_signatures': 'required',
})

PAYLOAD = (
    b"It\xe2\x80\x99s a dangerous business, Frodo, going out your "
    b"door. You step onto the road, and if you don't keep your feet, "
    b"there\xe2\x80\x99s no knowing where you might be swept off "
    b"to."
)

ENCODED_PAYLOAD_FIG_7 = b'SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4'

K_3_2_EC = {
    "kty": "EC",
    "kid": "bilbo.baggins@hobbiton.example",
    "use": "sig",
    "crv": "P-521",
    "x": "AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt",
    "y": "AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1",
    "d": "AAhRON2r9cqXX1hg-RoI6R1tX5p2rUAYdmpHZoC1XNM56KtscrX6zbKipQrCW9CGZH3T4ubpnoTKLDYJ_fF3_rJt"
}

K_3_2_EC_PUBLIC = {
    "kty": "EC",
    "kid": "bilbo.baggins@hobbiton.example",
    "use": "sig",
    "crv": "P-521",
    "x": "AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt",
    "y": "AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1"
}

K_3_4_RSA = { # 3.4
    "kty": "RSA",
    "kid": "bilbo.baggins@hobbiton.example",
    "use": "sig",
    "n": "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5gHdrNP5zw",
    "e": "AQAB",
    "d": "bWUC9B-EFRIo8kpGfh0ZuyGPvMNKvYWNtB_ikiH9k20eT-O1q_I78eiZkpXxXQ0UTEs2LsNRS-8uJbvQ-A1irkwMSMkK1J3XTGgdrhCku9gRldY7sNA_AKZGh-Q661_42rINLRCe8W-nZ34ui_qOfkLnK9QWDDqpaIsA-bMwWWSDFu2MUBYwkHTMEzLYGqOe04noqeq1hExBTHBOBdkMXiuFhUq1BU6l-DqEiWxqg82sXt2h-LMnT3046AOYJoRioz75tSUQfGCshWTBnP5uDjd18kKhyv07lhfSJdrPdM5Plyl21hsFf4L_mHCuoFau7gdsPfHPxxjVOcOpBrQzwQ",
    "p": "3Slxg_DwTXJcb6095RoXygQCAZ5RnAvZlno1yhHtnUex_fp7AZ_9nRaO7HX_-SFfGQeutao2TDjDAWU4Vupk8rw9JR0AzZ0N2fvuIAmr_WCsmGpeNqQnev1T7IyEsnh8UMt-n5CafhkikzhEsrmndH6LxOrvRJlsPp6Zv8bUq0k",
    "q": "uKE2dh-cTf6ERF4k4e_jy78GfPYUIaUyoSSJuBzp3Cubk3OCqs6grT8bR_cu0Dm1MZwWmtdqDyI95HrUeq3MP15vMMON8lHTeZu2lmKvwqW7anV5UzhM1iZ7z4yMkuUwFWoBvyY898EXvRD-hdqRxHlSqAZ192zB3pVFJ0s7pFc",
    "dp": "B8PVvXkvJrj2L-GYQ7v3y9r6Kw5g9SahXBwsWUzp19TVlgI-YV85q1NIb1rxQtD-IsXXR3-TanevuRPRt5OBOdiMGQp8pbt26gljYfKU_E9xn-RULHz0-ed9E9gXLKD4VGngpz-PfQ_q29pk5xWHoJp009Qf1HvChixRX59ehik",
    "dq": "CLDmDGduhylc9o7r84rEUVn7pzQ6PF83Y-iBZx5NT-TpnOZKF1pErAMVeKzFEl41DlHHqqBLSM0W1sOFbwTxYWZDm6sI6og5iTbwQGIC3gnJKbi_7k_vJgGHwHxgPaX2PnvP-zyEkDERuf-ry4c_Z11Cq9AqC2yeL6kdKT1cYF8",
    "qi": "3PiqvXQN0zwMeE-sBvZgi289XP9XCQF3VWqPzMKnIgQp7_Tugo6-NZBKCQsMf3HaEGBjTVJs_jcK8-TRXvaKe-7ZMaQj8VfBdYkssbu0NKDDhjJ-GtiseaDVWt7dcH0cfwxgFUHpQh7FoCrjFJ6h6ZEpMF6xmujs4qMpPz8aaI4"
}

K_3_4_RSA_PUBLIC = { # 3.3
    "kty": "RSA",
    "kid": "bilbo.baggins@hobbiton.example",
    "use": "sig",
    "n": "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5gHdrNP5zw",
    "e": "AQAB"
}

K_3_5_SIG = {
    "kty": "oct",
    "kid": "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
    "use": "sig",
    "alg": "HS256",
    "k": "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg"
}

PROTECTED_4_1_RS256 = 'eyJhbGciOiJSUzI1NiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9'

SIGNING_INPUT_4_1_RS256 = b'eyJhbGciOiJSUzI1NiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4'

PROTECTED_4_2_PS384 = b'eyJhbGciOiJQUzM4NCIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9'

SIGNING_INPUT_4_2_PS384 = b'beyJhbGciOiJQUzM4NCIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4'

PROTECTED_4_2_ES512 = b'eyJhbGciOiJFUzUxMiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9'

SIGNING_INPUT_4_2_ES512 = b'eyJhbGciOiJFUzUxMiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4'

PROTECTED_4_4_HS256 = b'eyJhbGciOiJIUzI1NiIsImtpZCI6IjAxOGMwYWU1LTRkOWItNDcxYi1iZmQ2LWVlZjMxNGJjNzAzNyJ9'

SIGNING_INPUT_4_4_HS256 = b'eyJhbGciOiJIUzI1NiIsImtpZCI6IjAxOGMwYWU1LTRkOWItNDcxYi1iZmQ2LWVlZjMxNGJjNzAzNyJ9.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4'


@pytest.mark.parametrize("claims", [
    K_3_2_EC_PUBLIC,
    K_3_2_EC,
    K_3_4_RSA,
    K_3_4_RSA_PUBLIC,
    K_3_5_SIG,
    { # 3.6
        "kty": "oct",
        "kid": "1e571774-2e08-40da-8308-e8d68773842d",
        "use": "enc",
        "alg": "A256GCM",
        "k": "AAPapAv4LbFbiVawEjagUBluYqN5rhna-8nuldDvOx8"
    }
])
def test_jwk_examples(claims: dict[str, Any]):
    """Tests parsing with the JWK examples in RFC 7520."""
    jwk.parse(claims)


@pytest.mark.parametrize("ek,ep,alg,protected,signing_input", [
    (K_3_4_RSA, K_3_4_RSA_PUBLIC, 'RS256', PROTECTED_4_1_RS256, SIGNING_INPUT_4_1_RS256),
    (K_3_4_RSA, K_3_4_RSA_PUBLIC, 'PS384', PROTECTED_4_2_PS384, SIGNING_INPUT_4_2_PS384),
    (K_3_2_EC, K_3_2_EC_PUBLIC, 'ES512', PROTECTED_4_2_ES512, SIGNING_INPUT_4_2_ES512),
    (K_3_5_SIG, None, 'HS256', PROTECTED_4_4_HS256, SIGNING_INPUT_4_4_HS256),
])
def test_jws(ek: str, ep: str | None, alg: str, protected: bytes, signing_input: bytes):
    k = jwk.parse(ek)
    p = jwk.parse(ep) if ep is not None else None
    s = jose.models.Signature.model_validate({
        'protected': {
            'alg': alg,
            'kid': k.kid
        }
    })
    assert b64decode_json(s.protected.encode()) == b64decode_json(protected)

    t = jose.encode(k, PAYLOAD, alg=alg)
    assert ENCODED_PAYLOAD_FIG_7 in t

    v = p or k
    assert jose.verify(v, t, policy=POLICY)
    jws = jose.inspect(t)
    assert jws.payload == PAYLOAD
    assert jose.verify(v, jws.compact(), policy=POLICY)
    assert jose.verify(v, jws.flattened(), policy=POLICY)
    assert jose.verify(v, jws.general(), policy=POLICY)
    assert ENCODED_PAYLOAD_FIG_7 in jws.compact()

    # Algorithm speficication is required for verify.
    if not v.alg:
        with pytest.raises(ValueError):
            jose.verify(v, jws.compact())
    with pytest.raises(ValueError):
        jose.verify(v, jws.compact(), algorithms={'ML-DSA-44'}) # is not in 7520


def test_jws_detached():
    alg = 'HS256'
    k = v = jwk.parse(K_3_5_SIG)
    t = jose.encode(k, PAYLOAD, alg=alg, detached=True)
    assert ENCODED_PAYLOAD_FIG_7 not in t

    jws = jose.inspect(t)
    assert jws.payload is None
    assert ENCODED_PAYLOAD_FIG_7 not in jws.compact()
    assert 'payload' not in jws.flattened()
    assert 'payload' not in jws.general()

    with pytest.raises(ValueError):
        assert jose.verify(v, jws.compact(), algorithms={alg})
    with pytest.raises(ValueError):
        assert jose.verify(v, jws.flattened(), algorithms={alg})
    with pytest.raises(ValueError):
        assert jose.verify(v, jws.general(), algorithms={alg})
    assert jose.verify(v, jws.compact(), policy=POLICY, payload=ENCODED_PAYLOAD_FIG_7)
    assert jose.verify(v, jws.flattened(), policy=POLICY, payload=ENCODED_PAYLOAD_FIG_7)
    assert jose.verify(v, jws.general(), policy=POLICY, payload=ENCODED_PAYLOAD_FIG_7)


def test_jws_protected_header():
    alg = 'HS256'
    k = v = jwk.parse(K_3_5_SIG)
    with pytest.raises(ValueError):
        # Format must be specified if unprotected parameters are used.
        jose.encode(k, PAYLOAD, alg=alg, header={'kid': k.kid})

    t = jose.encode(k, PAYLOAD, alg=alg, header={'kid': k.kid}, format='flattened')
    jws = jose.inspect(t)
    assert 'header' in jws.flattened()
    assert jose.verify(v, jws.flattened(), algorithms={alg})
    assert jose.verify(v, jws.general(), algorithms={alg})


def test_jws_multi():
    jws1 = jose.jws(PAYLOAD, format='general')
    k1 = jwk.parse(K_3_4_RSA)
    k2 = jwk.parse(K_3_2_EC)
    k3 = jwk.parse(K_3_5_SIG)

    assert jws1.payload == PAYLOAD
    jws1.sign(jwk.JSONWebKeySigner(k1), alg='RS256')
    jws1.sign(jwk.JSONWebKeySigner(k2), alg='ES512')
    jws1.sign(jwk.JSONWebKeySigner(k3), alg='HS256')

    t = bytes(jws1)
    jws2 = jose.inspect(t)
    assert len(jws2.signatures) == 3
    assert jws2.payload == PAYLOAD
    assert jose.verify(k1, t, policy=POLICY)
    assert jose.verify(k2, t, policy=POLICY)
    assert jose.verify(k3, t, policy=POLICY)
    assert jose.verify(k1, t, policy=POLICY)

    # Algorithms must be present or specified on the JWK.
    with pytest.raises(ValueError):
        jose.verify(k1, t)
    k1.root.alg = JSONWebAlgorithm.get('RS256')
    assert jose.verify(k1, t, algorithms={'RS256', 'HS256', 'ES512'})

    # Can not encode with multiple signatures.
    with pytest.raises(ValueError):
        jws2.compact()


def test_jws_multi_can_not_have_conflicting_cty():
    jws = jose.jws(PAYLOAD, format='general')
    k1 = jwk.parse(K_3_4_RSA)
    k2 = jwk.parse(K_3_2_EC)
    k3 = jwk.parse(K_3_5_SIG)

    assert jws.payload == PAYLOAD
    jws.sign(jwk.JSONWebKeySigner(k1), alg='RS256', media_type='image/jpeg')
    jws.sign(jwk.JSONWebKeySigner(k2), alg='ES512', media_type='image/png')
    jws.sign(jwk.JSONWebKeySigner(k3), alg='HS256')

    t = jws.general()
    with pytest.raises(jose.HeaderParameterConflict):
        jose.verify(k1, t, algorithms={'RS256'})


def test_jws_multi_can_not_have_conflicting_typ():
    jws = jose.jws(PAYLOAD, format='general')
    k1 = jwk.parse(K_3_4_RSA)
    k2 = jwk.parse(K_3_2_EC)
    k3 = jwk.parse(K_3_5_SIG)

    assert jws.payload == PAYLOAD
    jws.sign(jwk.JSONWebKeySigner(k1), alg='RS256', protected={'typ': 'jwt'})
    jws.sign(jwk.JSONWebKeySigner(k2), alg='ES512', protected={'typ': 'at+jwt'})
    jws.sign(jwk.JSONWebKeySigner(k3), alg='HS256')

    t = jws.general()
    with pytest.raises(jose.HeaderParameterConflict):
        jose.verify(k1, t, algorithms={'RS256'})