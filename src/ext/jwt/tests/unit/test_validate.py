import datetime
import re
from typing import Any

import pytest
import pydantic

from aegisx.ext import jwt


@pytest.mark.parametrize("claims", [
    {}
])
def test_basic_input(claims: dict[str, Any]):
    jwt.parse(claims)


@pytest.mark.parametrize("v", [
    {'iss': 'foo:bar'},
    {'aud': 'foo:bar'},
    {'aud': ['foo:bar']},
    {'aud': ['foo:bar', 'foo']},
])
def test_validate_raises_exception_on_syntax_errors(
    v: dict[str, Any]
):
    with pytest.raises(pydantic.ValidationError):
        jwt.parse(v)


@pytest.mark.parametrize("claims,required", [
    ({'iss': 'foo'}, {'sub'}),
    ({'foo': 'bar'}, {'bar'}), # non-standard
])
def test_validate_required_fields(claims: dict[str, Any], required: set[str]):
    with pytest.raises(jwt.InvalidToken):
        jwt.parse(claims, required=required)


def test_expired_token_is_rejected():
    with pytest.raises(jwt.InvalidToken):
        jwt.parse({
            'exp': datetime.datetime.now(datetime.timezone.utc)\
                - datetime.timedelta(seconds=1)
        }, leeway=0)


def test_not_effective_token_is_rejected():
    now = datetime.datetime.now(datetime.timezone.utc)
    with pytest.raises(jwt.InvalidToken):
        jwt.parse({
            'nbf': now + datetime.timedelta(days=1) 
        }, leeway=0)


@pytest.mark.parametrize("issuer", [ # type: ignore
    'https://github.com',
    re.compile(r'^(bar|baz)$')
])
def test_disallowed_issuer_is_rejected(issuer: str):
    profile = jwt.TokenValidationProfile(issuer=issuer)
    with pytest.raises(jwt.InvalidToken):
        jwt.parse(
            {'iss': 'foo'},
            profile=profile
        )


@pytest.mark.parametrize("subjects", [
    {'foo'},
    {re.compile(r'^foo$')},
    {'foo', re.compile(r'^foo$')}
])
def test_disallowed_subject_is_rejected(subjects: set[Any]):
    with pytest.raises(jwt.InvalidToken):
        jwt.parse({'sub': 'bar'}, subjects=subjects)

    with pytest.raises(jwt.InvalidToken):
        jwt.parse({}, subjects=subjects)


@pytest.mark.parametrize("subjects", [
    {'foo'},
    {re.compile(r'^foo$')},
    {'foo', re.compile(r'^foo$')},
])
def test_allowed_subject_is_accepted(subjects: set[Any]):
    jwt.parse({'sub': 'foo'}, subjects=subjects)


def test_issuer_is_required_if_specified():
    p = jwt.TokenValidationProfile(issuer='foo')
    with pytest.raises(jwt.InvalidToken):
        jwt.parse({}, profile=p)


@pytest.mark.parametrize("audience", [ # type: ignore
    {'https://github.com'},
    None
])
@pytest.mark.parametrize("aud", [
    "https://gitlab.com",
    {"https://gitlab.com"},
])
def test_disallowed_audience_is_rejected(audience: set[str], aud: str | set[str]):
    with pytest.raises(jwt.InvalidToken):
        jwt.parse(
            {'aud': aud},
            audience=audience
        )


def test_audience_is_required_if_specified():
    with pytest.raises(jwt.InvalidToken):
        jwt.parse({'sub': 'foo'}, audience={'bar'})


def test_extra_claims_are_not_allowed_by_default():
    with pytest.raises(pydantic.ValidationError):
        jwt.parse({'foo': 1})


def test_extra_claims_are_allowed_when_instructed():
    t = jwt.parse({'foo': 1}, extra='allow')
    assert t.model_extra is not None
    assert t.model_extra.get('foo') == 1


def test_maximum_age_is_enforced():
    with pytest.raises(jwt.InvalidToken):
        jwt.parse({'foo': 1, 'iat': 0}, extra='allow', max_age=30)


def test_maximum_age_requires_iat_claim():
    with pytest.raises(jwt.InvalidToken):
        jwt.parse({'foo': 1}, extra='allow', max_age=30)


def test_token_can_not_be_issued_in_the_future():
    now = datetime.datetime.now(datetime.timezone.utc)
    with pytest.raises(jwt.InvalidToken):
        jwt.parse({'iat': now + datetime.timedelta(seconds=1)}, leeway=0)


class CustomToken(jwt.JSONWebToken):
    foo: int


def test_jwt_type_is_respected():
    t = jwt.parse({'foo': 1}, cls=CustomToken)
    assert isinstance(t, CustomToken)


def test_allow_non_essential_claims():
    p = jwt.TokenValidationProfile.model_validate({
        'claims': {
            'sub': {'essential': False}
        }
    })
    jwt.parse({}, profile=p)