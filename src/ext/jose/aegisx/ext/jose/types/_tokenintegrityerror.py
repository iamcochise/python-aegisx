from ._tokenexception import TokenException


class TokenIntegrityError(TokenException):
    __module__: str = 'aegisx.ext.jose'