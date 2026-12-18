import contextlib


class Undecryptable(Exception):
    __module__: str = 'aegisx.ext.primitives'

    @contextlib.contextmanager
    @staticmethod
    def catch():
        try:
            yield
        except NotImplementedError:
            raise
        except Exception:
            raise Undecryptable