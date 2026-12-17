import contextlib


class Undecryptable(Exception):

    @contextlib.contextmanager
    @staticmethod
    def catch():
        try:
            yield
        except Exception:
            raise Undecryptable