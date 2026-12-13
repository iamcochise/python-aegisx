from ._tokenexception import TokenException


class TokenSemanticError(TokenException):
    __module__: str = 'aegisx.ext.jose'