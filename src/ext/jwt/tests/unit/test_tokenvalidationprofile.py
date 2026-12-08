from typing import Any

import pydantic
import pytest

from aegisx.ext import jwt


def test_profile_requires_jsonwebtoken_subclass():
    with pytest.raises(pydantic.ValidationError):
        jwt.TokenValidationProfile.model_validate({
            'kind': pydantic.BaseModel
        })


@pytest.mark.parametrize("kind", [
    jwt.JSONWebToken | pydantic.BaseModel,
    int | str
])
def test_profile_requires_union_of_jsonwebtoken_subclass(kind: Any):
    with pytest.raises(pydantic.ValidationError):
        jwt.TokenValidationProfile.model_validate({
            'kind': kind
        })