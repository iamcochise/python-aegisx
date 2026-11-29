import ast
from typing import Any

import pytest
from pydantic import TypeAdapter
from pydantic import ValidationError

from aegisx.ext.jwk.types import KeyOperationSet


@pytest.mark.parametrize(
    'ops,expected_use',
    [
        ([], None),
        (['sign'], 'sig'),
        (['verify'], 'sig'),
        (['sign', 'verify'], 'sig'),
        (['wrapKey'], 'enc'),
        (['unwrapKey'], 'enc'),
        (['wrapKey', 'unwrapKey'], 'enc'),
        (['encrypt'], 'enc'),
        (['decrypt'], 'enc'),
        (['encrypt', 'decrypt'], 'enc'),
        (['deriveBits'], None),
        (['deriveKey'], None)
    ]
)
def test_fromiterable_valid_groups_and_use(ops: list[str], expected_use: str | None):
    kos = KeyOperationSet.fromiterable(ops)

    assert isinstance(kos, KeyOperationSet)
    assert kos == set(ops)
    assert kos.use == expected_use


def test_fromiterable_different_iterable_types():
    from_tuple = KeyOperationSet.fromiterable(('sign', 'verify'))
    from_set = KeyOperationSet.fromiterable({'encrypt', 'decrypt'})
    from_gen = KeyOperationSet.fromiterable(op for op in ['wrapKey', 'unwrapKey'])

    assert from_tuple == {'sign', 'verify'}
    assert from_set == {'encrypt', 'decrypt'}
    assert from_gen == {'wrapKey', 'unwrapKey'}


@pytest.mark.parametrize('non_iterable', [123, None, 3.14, object()])
def test_fromiterable_non_iterable_raises_type_error(non_iterable: Any):
    with pytest.raises(TypeError, match='non-iterable'):
        KeyOperationSet.fromiterable(non_iterable)


@pytest.mark.parametrize(
    'incompatible_ops',
    [
        ['sign', 'encrypt'],
        ['verify', 'decrypt'],
        ['encrypt', 'wrapKey'],
        ['decrypt', 'unwrapKey'],
        ['sign', 'deriveBits'],
        ['sign', 'deriveKey'],
        ['encrypt', 'deriveKey']
    ]
)
def test_fromiterable_incompatible_operations_raises_value_error(incompatible_ops: list[str]):
    with pytest.raises(ValueError, match='Incompatible key operations'):
        KeyOperationSet.fromiterable(incompatible_ops)


def test_fromiterable_invalid_operation_raises_validation_error():
    with pytest.raises(ValidationError):
        KeyOperationSet.fromiterable(['invalid_op'])

    with pytest.raises(ValidationError):
        KeyOperationSet.fromiterable('sign')


def test_fromstring_all_branches():
    assert KeyOperationSet.fromstring('') == set()
    assert KeyOperationSet.fromstring('   \t\n  ') == set()
    assert KeyOperationSet.fromstring('sign') == {'sign'}
    assert KeyOperationSet.fromstring('  sign   verify\t ') == {'sign', 'verify'}
    assert KeyOperationSet.fromstring('deriveKey\nderiveBits') == {'deriveKey', 'deriveBits'}


def test_init_use_branches():
    assert KeyOperationSet().use is None
    assert KeyOperationSet(['sign']).use == 'sig'
    assert KeyOperationSet(['verify']).use == 'sig'
    assert KeyOperationSet(['wrapKey']).use == 'enc'
    assert KeyOperationSet(['unwrapKey']).use == 'enc'
    assert KeyOperationSet(['encrypt']).use == 'enc'
    assert KeyOperationSet(['decrypt']).use == 'enc'
    assert KeyOperationSet(['deriveBits']).use is None
    assert KeyOperationSet(['deriveKey']).use is None
    assert KeyOperationSet(['sign', 'encrypt']).use == 'enc'


@pytest.mark.parametrize(
    'ops,expected_public,expected_use',
    [ # type: ignore
        ([], set(), None),
        (['sign', 'verify'], {'verify'}, 'sig'),
        (['sign'], set(), None),
        (['verify'], {'verify'}, 'sig'),
        (['encrypt', 'decrypt'], {'encrypt'}, 'enc'),
        (['decrypt'], set(), None),
        (['wrapKey', 'unwrapKey'], {'wrapKey'}, 'enc'),
        (['unwrapKey'], set(), None),
        (['deriveBits'], set(), None),
        (['deriveKey'], set(), None)
    ]
)
def test_public_all_branches(ops: list[str], expected_public: set[str], expected_use: str | None):
    kos = KeyOperationSet(ops)
    pub = kos.public()

    assert isinstance(pub, KeyOperationSet)
    assert pub == expected_public
    assert pub.use == expected_use


def test_str_and_repr():
    empty = KeyOperationSet()
    assert str(empty) == ''
    assert repr(empty) == 'set()'

    single = KeyOperationSet(['deriveKey'])
    assert str(single) == 'deriveKey'
    assert ast.literal_eval(repr(single)) == {'deriveKey'}

    multi = KeyOperationSet(['verify', 'sign'])
    assert str(multi) == 'sign verify'
    assert ast.literal_eval(repr(multi)) == {'sign', 'verify'}


def test_pydantic_core_and_json_schema_all_paths():
    adapter = TypeAdapter(KeyOperationSet)

    existing = KeyOperationSet(['verify', 'sign'])
    assert adapter.validate_python(existing) is existing

    from_list = adapter.validate_python(['deriveKey'])
    assert isinstance(from_list, KeyOperationSet)
    assert from_list == {'deriveKey'}
    assert from_list.use is None

    from_empty = adapter.validate_python([])
    assert isinstance(from_empty, KeyOperationSet)
    assert from_empty == set()

    assert adapter.validate_json('"sign verify"') == {'sign', 'verify'}
    assert adapter.validate_json('"deriveKey"') == {'deriveKey'}
    assert adapter.validate_json('""') == set()

    assert adapter.dump_python(existing) == 'sign verify'
    assert adapter.dump_json(existing) == b'"sign verify"'
    assert adapter.dump_python(from_list) == 'deriveKey'
    assert adapter.dump_json(from_list) == b'"deriveKey"'

    assert adapter.json_schema() == {'type': 'string'}

    with pytest.raises(ValidationError):
        adapter.validate_python('sign')

    with pytest.raises(ValidationError):
        adapter.validate_python(['invalid_op'])

    with pytest.raises(ValidationError):
        adapter.validate_python(['sign', 'deriveKey'])

    with pytest.raises(TypeError):
        adapter.validate_python(123)

    with pytest.raises(TypeError):
        adapter.validate_json('123')