import ast
import collections
import copy
import json
import types
from typing import cast
from typing import Any

import pydantic
import pytest
from pydantic import TypeAdapter
from pydantic import ValidationError

from aegisx.ext.jwk import types as jwk_types
from aegisx.ext.jwk.types import KeyOperationSet


def test_module_exports():
    assert 'KeyOperationSet' in jwk_types.__all__
    assert hasattr(jwk_types, 'KeyOperationSet')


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

    assert type(kos) is KeyOperationSet
    assert kos == set(ops)
    assert kos.use == expected_use


def test_fromiterable_returns_existing_instance_and_allows_mixed():
    existing = KeyOperationSet(['sign', 'verify'])
    assert KeyOperationSet.fromiterable(existing) is existing

    mixed = KeyOperationSet.fromiterable(['sign', 'encrypt'])
    assert type(mixed) is KeyOperationSet
    assert mixed == {'sign', 'encrypt'}
    assert mixed.use is None


def test_fromiterable_iterable_variants_and_deduplication():
    CustomIter = types.new_class(
        'CustomIter',
        tuple(),
        None,
        lambda ns: ns.update({'__iter__': lambda _: iter(['sign', 'verify'])}) # type: ignore
    )
    mapping = {'a': 'encrypt', 'b': 'decrypt'}

    from_tuple = KeyOperationSet.fromiterable(('verify', 'sign'))
    from_set = KeyOperationSet.fromiterable({'decrypt', 'encrypt'})
    from_frozenset = KeyOperationSet.fromiterable(frozenset(['unwrapKey', 'wrapKey']))
    from_deque = KeyOperationSet.fromiterable(collections.deque(['sign', 'verify']))
    from_iter = KeyOperationSet.fromiterable(iter(['encrypt', 'decrypt']))
    from_gen = KeyOperationSet.fromiterable(op for op in ['sign', 'sign', 'verify'])
    from_dict_keys = KeyOperationSet.fromiterable({'sign': 1, 'verify': 2})
    from_dict_values = KeyOperationSet.fromiterable(mapping.values())
    from_custom_iter = KeyOperationSet.fromiterable(CustomIter())

    assert from_tuple == {'sign', 'verify'}
    assert from_set == {'encrypt', 'decrypt'}
    assert from_frozenset == {'wrapKey', 'unwrapKey'}
    assert from_deque == {'sign', 'verify'}
    assert from_iter == {'encrypt', 'decrypt'}
    assert from_gen == {'sign', 'verify'}
    assert from_dict_keys == {'sign', 'verify'}
    assert from_dict_values == {'encrypt', 'decrypt'}
    assert from_custom_iter == {'sign', 'verify'}


@pytest.mark.parametrize(
    'non_iterable_or_text',
    [123, None, 3.14, True, False, object(), '', 'sign', b'', b'sign']
)
def test_fromiterable_non_iterable_or_string_raises_value_error(non_iterable_or_text: Any):
    with pytest.raises(ValueError, match='Can not create KeyOperationSet from'):
        KeyOperationSet.fromiterable(non_iterable_or_text)


@pytest.mark.parametrize(
    'invalid',
    [
        ['invalid_op'],
        ['SIGN'],
        ['Verify'],
        ['sign', 'unknown'],
        [123],
        [None]
    ]
)
def test_fromiterable_invalid_operation_raises_validation_error(invalid: Any):
    with pytest.raises(ValidationError):
        KeyOperationSet.fromiterable(invalid)


@pytest.mark.parametrize(
    'incompatible_ops',
    [
        ['sign', 'encrypt'],
        ['sign', 'decrypt'],
        ['sign', 'wrapKey'],
        ['sign', 'unwrapKey'],
        ['verify', 'encrypt'],
        ['verify', 'decrypt'],
        ['verify', 'wrapKey'],
        ['verify', 'unwrapKey'],
        ['encrypt', 'wrapKey'],
        ['encrypt', 'unwrapKey'],
        ['decrypt', 'wrapKey'],
        ['decrypt', 'unwrapKey'],
        ['sign', 'deriveBits'],
        ['verify', 'deriveBits'],
        ['sign', 'deriveKey'],
        ['verify', 'deriveKey'],
        ['encrypt', 'deriveBits'],
        ['decrypt', 'deriveBits'],
        ['encrypt', 'deriveKey'],
        ['decrypt', 'deriveKey'],
        ['wrapKey', 'deriveBits'],
        ['unwrapKey', 'deriveBits'],
        ['wrapKey', 'deriveKey'],
        ['unwrapKey', 'deriveKey'],
        ['deriveBits', 'deriveKey'],
        ['sign', 'verify', 'encrypt']
    ]
)
def test_pydantic_incompatible_operations_strict_vs_lax(incompatible_ops: list[str]):
    adapter = TypeAdapter(KeyOperationSet)
    payload_json = json.dumps(incompatible_ops)
    existing_incompatible = KeyOperationSet(incompatible_ops)

    with pytest.raises(ValidationError, match='Incompatible key operations'):
        adapter.validate_python(incompatible_ops)

    with pytest.raises(ValidationError, match='Incompatible key operations'):
        adapter.validate_python(existing_incompatible)

    with pytest.raises(ValidationError, match='Incompatible key operations'):
        adapter.validate_python(incompatible_ops, context={'mode': 'strict'})

    with pytest.raises(ValidationError, match='Incompatible key operations'):
        adapter.validate_json(payload_json)

    with pytest.raises(ValidationError, match='Incompatible key operations'):
        adapter.validate_json(payload_json, context={'mode': 'strict'})

    lax_instance = adapter.validate_python(existing_incompatible, context={'mode': 'lax'})
    assert lax_instance is existing_incompatible

    lax_py = adapter.validate_python(incompatible_ops, context={'mode': 'lax'})
    assert type(lax_py) is KeyOperationSet
    assert lax_py == set(incompatible_ops)

    lax_json = adapter.validate_json(payload_json, context={'mode': 'lax'})
    assert type(lax_json) is KeyOperationSet
    assert lax_json == set(incompatible_ops)


@pytest.mark.parametrize(
    'ops,expected_msg',
    [
        (['sign', 'encrypt'], 'Incompatible key operations in {encrypt, sign}'),
        (['deriveKey', 'deriveBits'], 'Incompatible key operations in {deriveBits, deriveKey}'),
        (['sign', 'verify', 'wrapKey'], 'Incompatible key operations in {sign, verify, wrapKey}')
    ]
)
def test_pydantic_incompatible_error_message_is_sorted(ops: list[str], expected_msg: str):
    adapter = TypeAdapter(KeyOperationSet)

    with pytest.raises(ValidationError) as exc_py:
        adapter.validate_python(ops)
    assert expected_msg in str(exc_py.value)

    with pytest.raises(ValidationError) as exc_json:
        adapter.validate_json(json.dumps(ops))
    assert expected_msg in str(exc_json.value)


def test_init_use_branches_and_set_semantics():
    assert KeyOperationSet().use is None
    assert KeyOperationSet(['sign']).use == 'sig'
    assert KeyOperationSet(['verify']).use == 'sig'
    assert KeyOperationSet(['sign', 'verify']).use == 'sig'
    assert KeyOperationSet(['wrapKey']).use == 'enc'
    assert KeyOperationSet(['unwrapKey']).use == 'enc'
    assert KeyOperationSet(['encrypt']).use == 'enc'
    assert KeyOperationSet(['decrypt']).use == 'enc'
    assert KeyOperationSet(['encrypt', 'wrapKey']).use == 'enc'
    assert KeyOperationSet(['deriveBits']).use is None
    assert KeyOperationSet(['deriveKey']).use is None
    assert KeyOperationSet(['sign', 'encrypt']).use is None
    assert KeyOperationSet(['verify', 'unwrapKey']).use is None
    assert KeyOperationSet(['sign', 'deriveBits']).use is None
    assert KeyOperationSet(['encrypt', 'deriveKey']).use is None
    assert KeyOperationSet(['sign', 'encrypt', 'deriveKey']).use is None

    kos = KeyOperationSet(['sign', 'verify'])
    assert isinstance(kos, set)
    assert bool(kos) is True
    assert bool(KeyOperationSet()) is False
    assert kos == {'sign', 'verify'}
    assert kos == frozenset(['sign', 'verify'])
    assert kos != ['sign', 'verify']
    assert 'sign' in kos
    assert 'encrypt' not in kos
    assert len(kos) == 2
    assert (kos & {'verify'}) == {'verify'}
    assert (kos | {'sign'}) == {'sign', 'verify'}
    assert (kos - {'verify'}) == {'sign'}

    copied = copy.copy(kos)
    rebuilt = KeyOperationSet(kos)
    assert copied == kos
    assert rebuilt == kos
    assert rebuilt.use == 'sig'

    with pytest.raises(TypeError):
        hash(kos)


@pytest.mark.parametrize(
    'ops,expected_public,expected_use',
    [ # type: ignore
        ([], set(), None),
        (['sign', 'verify'], {'verify'}, 'sig'),
        (['sign'], set(), None),
        (['verify'], {'verify'}, 'sig'),
        (['encrypt', 'decrypt'], {'encrypt'}, 'enc'),
        (['encrypt'], {'encrypt'}, 'enc'),
        (['decrypt'], set(), None),
        (['wrapKey', 'unwrapKey'], {'wrapKey'}, 'enc'),
        (['wrapKey'], {'wrapKey'}, 'enc'),
        (['unwrapKey'], set(), None),
        (['deriveBits'], set(), None),
        (['deriveKey'], set(), None),
        (['sign', 'encrypt'], {'encrypt'}, 'enc')
    ]
)
def test_public_all_branches_idempotency_and_non_mutating(
    ops: list[str],
    expected_public: set[str],
    expected_use: str | None
):
    kos = KeyOperationSet(ops)
    snapshot = set(kos)
    pub = kos.public()

    assert type(pub) is KeyOperationSet
    assert pub == expected_public
    assert pub.use == expected_use
    assert pub.public() == pub
    assert kos == snapshot
    assert pub is not kos


def test_subclass_preservation_in_fromiterable_public_and_pydantic():
    SubKeyOperationSet = cast(type[KeyOperationSet], types.new_class('SubKeyOperationSet', (KeyOperationSet,)))

    from_cls = SubKeyOperationSet.fromiterable(['sign', 'verify'])
    assert type(from_cls) is SubKeyOperationSet
    assert from_cls.use == 'sig'

    sub_pub = from_cls.public()
    assert type(sub_pub) is SubKeyOperationSet
    assert sub_pub == {'verify'}
    assert sub_pub.use == 'sig'

    sub_empty_pub = SubKeyOperationSet(['deriveKey']).public()
    assert type(sub_empty_pub) is SubKeyOperationSet
    assert sub_empty_pub == set()
    assert sub_empty_pub.use is None

    sub_adapter = TypeAdapter(SubKeyOperationSet)
    val_py = sub_adapter.validate_python(['encrypt', 'decrypt'])
    val_json = sub_adapter.validate_json('["wrapKey", "unwrapKey"]')

    assert type(val_py) is SubKeyOperationSet
    assert val_py.use == 'enc'
    assert type(val_json) is SubKeyOperationSet
    assert val_json.use == 'enc'
    assert sub_adapter.validate_python(val_py) is val_py
    assert sub_adapter.dump_python(val_py) == ['decrypt', 'encrypt']
    assert sub_adapter.json_schema()['type'] == 'array'


def test_repr():
    empty = KeyOperationSet()
    assert repr(empty) == 'set()'

    single = KeyOperationSet(['deriveKey'])
    assert ast.literal_eval(repr(single)) == {'deriveKey'}

    multi = KeyOperationSet(['verify', 'sign'])
    assert ast.literal_eval(repr(multi)) == {'sign', 'verify'}


@pytest.mark.parametrize(
    'ops,expected_sorted,expected_use',
    [
        ([], [], None),
        (['verify', 'sign'], ['sign', 'verify'], 'sig'),
        (['wrapKey', 'unwrapKey'], ['unwrapKey', 'wrapKey'], 'enc'),
        (['encrypt', 'decrypt'], ['decrypt', 'encrypt'], 'enc'),
        (['deriveBits'], ['deriveBits'], None),
        (['deriveKey'], ['deriveKey'], None)
    ]
)
def test_pydantic_python_json_and_serialization_roundtrip(
    ops: list[str],
    expected_sorted: list[str],
    expected_use: str | None
):
    adapter = TypeAdapter(KeyOperationSet)

    from_py = adapter.validate_python(ops)
    assert type(from_py) is KeyOperationSet
    assert from_py == set(ops)
    assert from_py.use == expected_use
    assert adapter.validate_python(from_py) is from_py

    from_json = adapter.validate_json(json.dumps(ops))
    assert type(from_json) is KeyOperationSet
    assert from_json == set(ops)
    assert from_json.use == expected_use

    dumped_py = adapter.dump_python(from_py)
    assert dumped_py == expected_sorted
    assert type(dumped_py) is list

    dumped_json = adapter.dump_json(from_py)
    assert isinstance(dumped_json, bytes)
    assert json.loads(dumped_json) == expected_sorted

    roundtrip_py = adapter.validate_python(dumped_py)
    roundtrip_json = adapter.validate_json(dumped_json)
    assert roundtrip_py == from_py
    assert roundtrip_json == from_py
    assert roundtrip_py.use == expected_use
    assert roundtrip_json.use == expected_use


@pytest.mark.parametrize(
    'invalid_py',
    [
        '',
        'sign',
        b'',
        b'sign',
        123,
        None,
        True,
        1.5,
        ['invalid_op'],
        ['sign', 'encrypt'],
        ['deriveBits', 'deriveKey']
    ]
)
def test_pydantic_python_validation_errors(invalid_py: Any):
    adapter = TypeAdapter(KeyOperationSet)

    with pytest.raises(ValidationError):
        adapter.validate_python(invalid_py)


@pytest.mark.parametrize(
    'invalid_json',
    [
        '""',
        '"sign"',
        '123',
        'null',
        'true',
        '1.5',
        '["invalid_op"]',
        '["sign", "encrypt"]',
        '["deriveBits", "deriveKey"]',
        '[123]',
        '[invalid'
    ]
)
def test_pydantic_json_validation_errors(invalid_json: str):
    adapter = TypeAdapter(KeyOperationSet)

    with pytest.raises(ValidationError):
        adapter.validate_json(invalid_json)


def test_pydantic_json_schema_containers_and_base_model():
    adapter_schema = TypeAdapter(KeyOperationSet).json_schema()
    assert adapter_schema['type'] == 'array'

    dict_adapter = TypeAdapter(dict[str, KeyOperationSet])
    nested = dict_adapter.validate_json('{"a": ["verify", "sign"], "b": ["deriveKey"]}')
    assert type(nested['a']) is KeyOperationSet
    assert type(nested['b']) is KeyOperationSet
    assert dict_adapter.dump_python(nested) == {'a': ['sign', 'verify'], 'b': ['deriveKey']}


    class RequiredModel(pydantic.BaseModel):
        key_ops: KeyOperationSet

    class OptionalModel(pydantic.BaseModel):
        key_ops: KeyOperationSet | None = None

    with pytest.raises(ValidationError):
        RequiredModel() # type: ignore

    req = RequiredModel.model_validate({'key_ops': ['verify', 'sign']})
    assert type(req.key_ops) is KeyOperationSet
    assert req.key_ops == {'sign', 'verify'}
    assert req.key_ops.use == 'sig'
    assert req.model_dump() == {'key_ops': ['sign', 'verify']}
    assert req.model_dump(mode='json') == {'key_ops': ['sign', 'verify']}
    assert json.loads(req.model_dump_json()) == {'key_ops': ['sign', 'verify']}

    req_from_json = RequiredModel.model_validate_json('{"key_ops": ["decrypt", "encrypt"]}')
    assert type(req_from_json.key_ops) is KeyOperationSet
    assert req_from_json.key_ops == {'encrypt', 'decrypt'}
    assert req_from_json.key_ops.use == 'enc'

    with pytest.raises(ValidationError):
        RequiredModel.model_validate({'key_ops': ['sign', 'encrypt']})

    with pytest.raises(ValidationError):
        RequiredModel.model_validate_json('{"key_ops": ["sign", "encrypt"]}')

    lax_model_py = RequiredModel.model_validate({'key_ops': ['sign', 'encrypt']}, context={'mode': 'lax'})
    assert type(lax_model_py.key_ops) is KeyOperationSet
    assert lax_model_py.key_ops == {'sign', 'encrypt'}
    assert lax_model_py.key_ops.use is None

    lax_model_json = RequiredModel.model_validate_json('{"key_ops": ["sign", "encrypt"]}', context={'mode': 'lax'})
    assert type(lax_model_json.key_ops) is KeyOperationSet
    assert lax_model_json.key_ops == {'sign', 'encrypt'}
    assert lax_model_json.key_ops.use is None

    opt_default = OptionalModel()
    assert opt_default.key_ops is None
    assert opt_default.model_dump() == {'key_ops': None}

    opt_set = OptionalModel(key_ops=KeyOperationSet(['deriveKey']))
    assert type(opt_set.key_ops) is KeyOperationSet
    assert opt_set.key_ops == {'deriveKey'}
    assert opt_set.model_dump() == {'key_ops': ['deriveKey']}

    model_schema = RequiredModel.model_json_schema()
    assert model_schema['properties']['key_ops']['type'] == 'array'