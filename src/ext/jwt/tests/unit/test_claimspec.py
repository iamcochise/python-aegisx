import pydantic
import pytest

from aegisx.ext import jwt


def test_single_value_becomes_values():
    spec = jwt.ClaimSpec.model_validate({'value': 'foo'})
    assert spec.values == ['foo']
    assert spec.model_dump_json(exclude_unset=True) == '{"value":"foo"}'


def test_value_and_values_are_exclusive():
    with pytest.raises(pydantic.ValidationError):
        jwt.ClaimSpec.model_validate({'value': 'foo', 'values': ['foo']})