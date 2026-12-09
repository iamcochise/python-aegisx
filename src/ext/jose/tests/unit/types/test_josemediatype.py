import json

import pydantic
import pytest
from pydantic import TypeAdapter
from pydantic import ValidationError

from aegisx.ext.jose.types import JOSEMediaType


@pytest.mark.parametrize(
    'raw,expected',
    [
        ('JWT', 'application/jwt'),
        ('jwt', 'application/jwt'),
        ('JOSE', 'application/jose'),
        ('JOSE+JSON', 'application/jose+json'),
        ('Application/JWT', 'application/jwt'),
        ('audio/mpeg', 'audio/mpeg'),
        ('example/custom', 'example/custom'),
        ('font/woff2', 'font/woff2'),
        ('haptics/ivs', 'haptics/ivs'),
        ('Image/JPEG', 'image/jpeg'),
        ('message/rfc822', 'message/rfc822'),
        ('model/gltf+json', 'model/gltf+json'),
        ('Text/Plain', 'text/plain'),
        ('video/mp4', 'video/mp4'),
        ('application/vnd.a/b', 'application/vnd.a/b')
    ]
)
def test_canonicalize_and_fromstring_valid(raw: str, expected: str):
    assert JOSEMediaType.canonicalize(raw) == expected

    mt = JOSEMediaType.fromstring(raw)
    assert type(mt) is JOSEMediaType
    assert str(mt) == expected


def test_serialize_all_branches():
    assert JOSEMediaType.fromstring('JWT').serialize() == 'jwt'
    assert JOSEMediaType.fromstring('application/jose+json').serialize() == 'jose+json'
    assert JOSEMediaType.fromstring('image/jpeg').serialize() == 'image/jpeg'
    assert JOSEMediaType.fromstring('application/vnd.a/b').serialize() == 'application/vnd.a/b'
    assert JOSEMediaType('APPLICATION/JWT').serialize() == 'jwt'


def test_eq_and_hash_all_branches():
    mt = JOSEMediaType.fromstring('JWT')

    assert mt == 'JWT'
    assert mt == 'jwt'
    assert mt == 'application/jwt'
    assert mt == 'Application/JWT'
    assert mt == JOSEMediaType.fromstring('application/jwt')

    assert (mt == 'image/jpeg') is False
    assert (mt == 'invalid/type') is False
    assert (mt == 123) is False
    assert (mt == None) is False
    assert mt.__eq__(123) is NotImplemented

    assert hash(mt) == hash('application/jwt')
    assert len({mt, JOSEMediaType.fromstring('application/jwt')}) == 1


def test_pydantic_python_json_serialization_and_schema():
    adapter = TypeAdapter(JOSEMediaType)

    from_py_short = adapter.validate_python('JWT')
    assert type(from_py_short) is JOSEMediaType
    assert str(from_py_short) == 'application/jwt'

    from_py_full = adapter.validate_python('Image/JPEG')
    assert type(from_py_full) is JOSEMediaType
    assert str(from_py_full) == 'image/jpeg'

    from_py_existing = adapter.validate_python(from_py_short)
    assert type(from_py_existing) is JOSEMediaType
    assert from_py_existing == from_py_short

    from_json_short = adapter.validate_json('"JOSE+JSON"')
    assert type(from_json_short) is JOSEMediaType
    assert str(from_json_short) == 'application/jose+json'

    from_json_full = adapter.validate_json('"text/plain"')
    assert type(from_json_full) is JOSEMediaType
    assert str(from_json_full) == 'text/plain'

    assert adapter.dump_python(from_py_short) == 'jwt'
    assert adapter.dump_python(from_py_full) == 'image/jpeg'
    assert json.loads(adapter.dump_json(from_py_short)) == 'jwt'
    assert json.loads(adapter.dump_json(from_py_full)) == 'image/jpeg'

    assert adapter.validate_json(adapter.dump_json(from_py_short)) == from_py_short
    assert adapter.validate_json(adapter.dump_json(from_py_full)) == from_py_full

    assert adapter.json_schema() == {'maxLength': 255, 'type': 'string'}

    for invalid_py in (123, None, ['jwt'], 'invalid/type', 'a' * 256):
        with pytest.raises(ValidationError):
            adapter.validate_python(invalid_py)

    for invalid_json in ('123', 'null', '["jwt"]', '"invalid/type"'):
        with pytest.raises(ValidationError):
            adapter.validate_json(invalid_json)


def test_pydantic_base_model_integration():
    class HeaderModel(pydantic.BaseModel):
        typ: JOSEMediaType | None = None
        cty: JOSEMediaType | None = None

    empty = HeaderModel()
    assert empty.typ is None
    assert empty.cty is None

    model = HeaderModel.model_validate({'typ': 'JOSE', 'cty': 'Image/JPEG'})
    assert type(model.typ) is JOSEMediaType
    assert type(model.cty) is JOSEMediaType
    assert model.typ == 'application/jose'
    assert model.cty == 'image/jpeg'
    assert model.model_dump() == {'typ': 'jose', 'cty': 'image/jpeg'}
    assert json.loads(model.model_dump_json()) == {'typ': 'jose', 'cty': 'image/jpeg'}


@pytest.mark.parametrize(
    'invalid',
    ['', '/', 'image/', 'application/', 'unknown/type', 'multipart/form-data', 'custom/foo/bar']
)
def test_canonicalize_and_fromstring_invalid(invalid: str):
    assert JOSEMediaType.canonicalize(invalid) is NotImplemented

    with pytest.raises(ValueError, match='Invalid media type'):
        JOSEMediaType.fromstring(invalid)