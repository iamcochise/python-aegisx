import pytest

from aegisx.ext.primitives import InvalidSignature
from aegisx.ext.primitives import Undecryptable


def test_undecryptable_context_guard():
    with pytest.raises(Undecryptable):
        with Undecryptable.catch():
            raise ValueError


def test_undecryptable_context_guard_does_not_catch_not_implemented():
    with pytest.raises(NotImplementedError):
        with Undecryptable.catch():
            raise NotImplementedError



def test_indvalidsignature_context_guard():
    with pytest.raises(InvalidSignature):
        with InvalidSignature.catch():
            raise ValueError


def test_invalidsignature_context_guard_does_not_catch_not_implemented():
    with pytest.raises(NotImplementedError):
        with InvalidSignature.catch():
            raise NotImplementedError