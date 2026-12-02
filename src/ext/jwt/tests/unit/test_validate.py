import datetime
from typing import Any

import pytest
import pydantic

from aegisx.ext import jwt


@pytest.mark.parametrize("v", [
    # Issuer is a StringOrURI
    {'iss': 'John Doe'},
    {'iss': 'https://github.com'},
    # Audience is a StringOrURI or list of StringOrURI
    {'aud': 'John Doe'},
    {'aud': ['John Doe']},
    {'aud': 'https://github.com'},
    {'aud': ['https://github.com']},
    {'exp': datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)},
    {'iat': datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)},
    {'nbf': datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)},
])
def test_validate_minimal(
    v: dict[str, Any]
):
    jwt.validate(v)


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
        jwt.validate(v)


def test_validate_required_fields():
    with pytest.raises(pydantic.ValidationError):
        jwt.validate({'iss': 'foo'}, required={'sub'})


def test_expired_token_is_rejected():
    with pytest.raises(pydantic.ValidationError):
        jwt.validate({
            'exp': datetime.datetime.now(datetime.timezone.utc)\
                - datetime.timedelta(seconds=1)
        })


def test_not_effective_token_is_rejected():
    now = datetime.datetime.now(datetime.timezone.utc)
    with pytest.raises(pydantic.ValidationError):
        jwt.validate({
            'nbf': now + datetime.timedelta(days=1) 
        })


@pytest.mark.parametrize("issuers", [ # type: ignore
    {'https://github.com'},
    set()
])
def test_disallowed_issuer_is_rejected(issuers: set[str]):
    with pytest.raises(pydantic.ValidationError):
        jwt.validate(
            {'iss': 'foo'},
            issuers=issuers
        )


@pytest.mark.parametrize("audience", [ # type: ignore
    {'https://github.com'},
    set()
])
@pytest.mark.parametrize("aud", [
    "https://gitlab.com",
    {"https://gitlab.com"},
    None
])
def test_disallowed_audience_is_rejected(audience: set[str], aud: str | set[str]):
    with pytest.raises(pydantic.ValidationError):
        jwt.validate(
            {'aud': aud},
            audience=audience
        )


def test_extra_claims_are_not_allowed_by_default():
    with pytest.raises(pydantic.ValidationError):
        jwt.validate({'foo': 1})


def test_extra_claims_are_allowed_when_instructed():
    t = jwt.validate({'foo': 1}, extra='allow')
    assert t.model_extra is not None
    assert t.model_extra.get('foo') == 1


class CustomToken(jwt.JSONWebToken):
    foo: int


def test_jwt_type_is_respected():
    t = jwt.validate({'foo': 1}, cls=CustomToken)
    assert isinstance(t, CustomToken)