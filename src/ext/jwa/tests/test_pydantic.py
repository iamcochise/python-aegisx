import json
from typing import Any

import pydantic
import pytest
from pydantic import TypeAdapter
from pydantic import ValidationError

from aegisx.ext.jwa import JSONWebAlgorithm


@pytest.mark.parametrize('alg_name', ['RS256', 'ES256', 'HS256'])
def test_pydantic_python_validation_valid(alg_name: str):
    adapter = TypeAdapter(JSONWebAlgorithm)

    from_str = adapter.validate_python(alg_name)
    assert isinstance(from_str, JSONWebAlgorithm)
    assert str(from_str) == alg_name
    assert from_str is JSONWebAlgorithm.get(alg_name)

    from_instance = adapter.validate_python(from_str)
    assert from_instance is from_str


@pytest.mark.parametrize(
    'invalid_py',
    [
        '',
        'UNKNOWN_ALG',
        'rs256',
        123,
        None,
        True,
        b'RS256',
        ['RS256'],
        {'name': 'RS256'}
    ]
)
def test_pydantic_python_validation_invalid(invalid_py: Any):
    adapter = TypeAdapter(JSONWebAlgorithm)

    with pytest.raises(ValidationError):
        adapter.validate_python(invalid_py)


@pytest.mark.parametrize('alg_name', ['RS256', 'ES256', 'HS256'])
def test_pydantic_json_validation_valid(alg_name: str):
    adapter = TypeAdapter(JSONWebAlgorithm)

    from_json = adapter.validate_json(json.dumps(alg_name))
    assert isinstance(from_json, JSONWebAlgorithm)
    assert str(from_json) == alg_name
    assert from_json is JSONWebAlgorithm.get(alg_name)


@pytest.mark.parametrize(
    'invalid_json',
    [
        '""',
        '"UNKNOWN_ALG"',
        '"rs256"',
        '123',
        'null',
        'true',
        '["RS256"]',
        '{}',
        'not-json'
    ]
)
def test_pydantic_json_validation_invalid(invalid_json: str):
    adapter = TypeAdapter(JSONWebAlgorithm)

    with pytest.raises(ValidationError):
        adapter.validate_json(invalid_json)


@pytest.mark.parametrize('alg_name', ['RS256', 'ES256', 'HS256'])
def test_pydantic_serialization_and_roundtrip(alg_name: str):
    adapter = TypeAdapter(JSONWebAlgorithm)
    alg = JSONWebAlgorithm.get(alg_name)

    dumped_py = adapter.dump_python(alg)
    assert type(dumped_py) is str
    assert dumped_py == alg_name

    dumped_json = adapter.dump_json(alg)
    assert isinstance(dumped_json, bytes)
    assert json.loads(dumped_json) == alg_name

    assert adapter.validate_python(dumped_py) is alg
    assert adapter.validate_json(dumped_json) is alg


def test_pydantic_json_schema():
    schema = TypeAdapter(JSONWebAlgorithm).json_schema()

    assert schema['type'] == 'string'
    assert schema['title'] == 'JSON Web Algorithm'


def test_pydantic_base_model_and_containers():

    class RequiredAlgModel(pydantic.BaseModel):
        alg: JSONWebAlgorithm

    class OptionalAlgModel(pydantic.BaseModel):
        alg: JSONWebAlgorithm | None = None

    with pytest.raises(ValidationError):
        RequiredAlgModel() # type: ignore

    with pytest.raises(ValidationError):
        RequiredAlgModel(alg='UNKNOWN_ALG') # type: ignore

    m_str = RequiredAlgModel(alg='RS256') # type: ignore
    assert isinstance(m_str.alg, JSONWebAlgorithm)
    assert m_str.alg is JSONWebAlgorithm.get('RS256')
    assert m_str.model_dump() == {'alg': 'RS256'}
    assert m_str.model_dump(mode='json') == {'alg': 'RS256'}
    assert json.loads(m_str.model_dump_json()) == {'alg': 'RS256'}

    m_instance = RequiredAlgModel.model_validate({'alg': JSONWebAlgorithm.get('ES256')})
    assert m_instance.alg is JSONWebAlgorithm.get('ES256')

    m_json = RequiredAlgModel.model_validate_json('{"alg": "HS256"}')
    assert m_json.alg is JSONWebAlgorithm.get('HS256')

    with pytest.raises(ValidationError):
        RequiredAlgModel.model_validate_json('{"alg": "UNKNOWN_ALG"}')

    opt_empty = OptionalAlgModel()
    assert opt_empty.alg is None
    assert opt_empty.model_dump() == {'alg': None}

    list_adapter = TypeAdapter(list[JSONWebAlgorithm])
    algs = list_adapter.validate_json('["RS256", "ES256", "HS256"]')
    assert [str(a) for a in algs] == ['RS256', 'ES256', 'HS256']
    assert list_adapter.dump_python(algs) == ['RS256', 'ES256', 'HS256']

    model_schema = RequiredAlgModel.model_json_schema()
    assert model_schema['properties']['alg']['type'] == 'string'
    assert model_schema['properties']['alg']['title'] == 'JSON Web Algorithm'