from typing import Protocol


class IValidationContext(Protocol):

    def must_validate(self) -> bool: ...