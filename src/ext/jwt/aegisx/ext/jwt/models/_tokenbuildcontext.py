from ._basetokenvalidationcontext import BaseTokenValidationContext


class TokenBuildContext(BaseTokenValidationContext):

    def must_validate(self) -> bool:
        return False