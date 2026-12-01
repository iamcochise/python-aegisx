import json

import pydantic
import pytest
from pydantic import TypeAdapter
from pydantic import ValidationError

from aegisx.ext.jwt.types import AudienceSet


def test_validate_and_fromstring():
    single = AudienceSet.fromstring('service-a')
    assert type(single) is AudienceSet
    assert single == {'service-a'}

    uri_single = AudienceSet.fromstring('https://api.example.com/v1')
    assert type(uri_single) is AudienceSet
    assert uri_single == {'https://api.example.com/v1'}

    multi = AudienceSet.validate(('service-b', 'service-a', 'service-a'))
    assert type(multi) is AudienceSet
    assert multi == {'service-a', 'service-b'}

    empty = AudienceSet.validate([])
    assert type(empty) is AudienceSet
    assert empty == set()

    with pytest.raises(ValidationError):
        AudienceSet.fromstring('://invalid')

    with pytest.raises(ValidationError):
        AudienceSet.validate(['service-a', '://invalid'])

    with pytest.raises(ValidationError):
        AudienceSet.validate([123]) # type: ignore


def test_serialize_all_length_branches():
    empty = AudienceSet()
    assert empty.serialize() == []

    single = AudienceSet(['service-a'])
    assert single.serialize() == 'service-a'

    multi = AudienceSet(['charlie', 'alpha', 'bravo'])
    assert multi.serialize() == ['alpha', 'bravo', 'charlie']


def test_pydantic_python_validation_and_serialization():
    adapter = TypeAdapter(AudienceSet)

    from_str = adapter.validate_python('service-a')
    assert type(from_str) is AudienceSet
    assert from_str == {'service-a'}

    from_uri = adapter.validate_python('https://auth.example.com')
    assert type(from_uri) is AudienceSet
    assert from_uri == {'https://auth.example.com'}

    from_list = adapter.validate_python(['b', 'a', 'a'])
    assert type(from_list) is AudienceSet
    assert from_list == {'a', 'b'}

    from_set = adapter.validate_python({'b', 'a'})
    assert type(from_set) is AudienceSet
    assert from_set == {'a', 'b'}

    from_existing = adapter.validate_python(from_str)
    assert type(from_existing) is AudienceSet
    assert from_existing == from_str

    from_empty = adapter.validate_python([])
    assert type(from_empty) is AudienceSet
    assert from_empty == set()

    assert adapter.dump_python(from_empty) == []
    assert adapter.dump_python(from_str) == 'service-a'
    assert adapter.dump_python(from_list) == ['a', 'b']

    assert json.loads(adapter.dump_json(from_empty)) == []
    assert json.loads(adapter.dump_json(from_str)) == 'service-a'
    assert json.loads(adapter.dump_json(from_list)) == ['a', 'b']

    for invalid in (123, None, tuple(['a']), {'a': 1}, '://invalid', ['://invalid']):
        with pytest.raises(ValidationError):
            adapter.validate_python(invalid)


def test_pydantic_json_validation_roundtrip_and_json_schema():
    adapter = TypeAdapter(AudienceSet)

    from_json_empty = adapter.validate_json('[]')
    assert type(from_json_empty) is AudienceSet
    assert from_json_empty == set()

    from_json_single_str = adapter.validate_json('"service-a"')
    assert type(from_json_single_str) is AudienceSet
    assert from_json_single_str == {'service-a'}

    from_json_single_uri = adapter.validate_json('"https://api.example.com"')
    assert type(from_json_single_uri) is AudienceSet
    assert from_json_single_uri == {'https://api.example.com'}

    from_json_single_list = adapter.validate_json('["service-a"]')
    assert type(from_json_single_list) is AudienceSet
    assert from_json_single_list == {'service-a'}

    from_json_multi = adapter.validate_json('["https://b.example.com", "service-a"]')
    assert type(from_json_multi) is AudienceSet
    assert from_json_multi == {'https://b.example.com', 'service-a'}

    for aud in (from_json_empty, from_json_single_str, from_json_multi):
        assert adapter.validate_json(adapter.dump_json(aud)) == aud

    for invalid_json in ('123', '{}', 'null', '"bad uri:with space"', '["bad uri:with space"]', '[123]'):
        with pytest.raises(ValidationError):
            adapter.validate_json(invalid_json)

    schema = adapter.json_schema()
    assert 'anyOf' in schema
    assert {'type': 'string'} in schema['anyOf']
    assert any(item.get('type') == 'array' for item in schema['anyOf'])


def test_pydantic_base_model_integration():

    class JWTModel(pydantic.BaseModel):
        aud: AudienceSet | None = None

    empty_model = JWTModel()
    assert empty_model.aud is None

    single_model = JWTModel.model_validate({'aud': 'service-a'})
    assert type(single_model.aud) is AudienceSet
    assert single_model.model_dump() == {'aud': 'service-a'}
    assert json.loads(single_model.model_dump_json()) == {'aud': 'service-a'}

    single_from_json = JWTModel.model_validate_json('{"aud": "service-a"}')
    assert type(single_from_json.aud) is AudienceSet
    assert single_from_json.aud == {'service-a'}

    multi_model = JWTModel.model_validate_json('{"aud": ["b", "a"]}')
    assert type(multi_model.aud) is AudienceSet
    assert multi_model.aud == {'a', 'b'}
    assert multi_model.model_dump() == {'aud': ['a', 'b']}