import pydantic
import pytest

from aegisx.ext import jwt



def test_context_requires_profile_subclass():
    jwt.TokenValidationContext(
        profile=jwt.TokenValidationProfile()
    )
    with pytest.raises(pydantic.ValidationError):
        jwt.TokenValidationContext(
            profile=pydantic.BaseModel
        )