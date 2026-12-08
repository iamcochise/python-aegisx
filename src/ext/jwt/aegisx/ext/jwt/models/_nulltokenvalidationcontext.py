from ._basetokenvalidationcontext import BaseTokenValidationContext


class NullTokenValidationContext(BaseTokenValidationContext):

    def must_validate(self) -> bool:
        return False