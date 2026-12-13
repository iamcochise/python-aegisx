from typing import TYPE_CHECKING

import pydantic

if TYPE_CHECKING:
    from ._josevalidationcontext import JOSEValidationContext
    from ._josevalidationpolicy import JOSEValidationPolicy
    from ._multisignature import MultiSignature


class JOSEValidationPolicyChain(pydantic.BaseModel):
    policies: list['JOSEValidationPolicy'] = pydantic.Field(
        default=...,
        min_length=1
    )

    def can_detach(self) -> bool:
        """Return a boolean indicating if the policy allows detached payloads."""
        return all([p.can_detach() for p in self.policies])

    def must_detach(self) -> bool:
        """Return a boolean indicating if the policy requires detached payloads."""
        return any([p.must_detach() for p in self.policies])