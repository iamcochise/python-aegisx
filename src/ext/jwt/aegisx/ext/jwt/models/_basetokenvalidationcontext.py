

class BaseTokenValidationContext:

    def is_valid(self) -> bool: # pragma: no cover
        return False

    def must_validate(self) -> bool: # pragma: no cover
        return True

    def reject(
        self,
        message: str,
        claim: str | None = None
    ) -> None: # pragma: no cover
        raise NotImplementedError