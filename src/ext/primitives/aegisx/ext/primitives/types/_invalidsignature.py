import contextlib

import cryptography.exceptions


class InvalidSignature(cryptography.exceptions.InvalidSignature):
    __module__: str = 'aegisx.ext.primitives'

    @contextlib.contextmanager
    @staticmethod
    def catch():
        try:
            yield
        except NotImplementedError:
            raise
        except Exception:
            raise InvalidSignature