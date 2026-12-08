from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aegisx.ext.jwt.models import TokenValidationContext


class InvalidToken(Exception):

    def __init__(self, context: 'TokenValidationContext'):
        self.context = context

    def __repr__(self): # pragma: no cover
        return 'InvalidToken()'