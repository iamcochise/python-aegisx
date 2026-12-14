from ._tokenintegrityerror import TokenIntegrityError


class InvalidSignature(TokenIntegrityError):
    __module__: str = 'aegisx.ext.jose'