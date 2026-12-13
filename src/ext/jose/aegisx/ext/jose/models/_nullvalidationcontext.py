

class NullValidationContext:

    def is_factory(self) -> bool:
        return False

    def must_validate(self) -> bool:
        return False