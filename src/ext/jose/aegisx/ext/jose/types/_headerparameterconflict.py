from ._tokensemanticerror import TokenSemanticError


class HeaderParameterConflict(TokenSemanticError):
    __module__: str = 'aegisx.ext.jose'