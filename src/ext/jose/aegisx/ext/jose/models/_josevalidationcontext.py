import datetime
from typing import TYPE_CHECKING

import pydantic

from ._josevalidationpolicy import JOSEValidationPolicy
#from ._josevalidationpolicychain import JOSEValidationPolicyChain
if TYPE_CHECKING:
    from ._multisignature import MultiSignature


class JOSEValidationContext(pydantic.BaseModel):
    now: pydantic.AwareDatetime = pydantic.Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )

    policy: JOSEValidationPolicy = pydantic.Field(
        default_factory=JOSEValidationPolicy
    )

    def is_factory(self) -> bool:
        return False

    def validate_jws(self, jws: 'MultiSignature') -> None:
        """Validates a JSON Web Signature (JWS) represented as a :class:`MultiSignature`
        object.
        """
        self.policy.verify_jws(jws)

    def must_validate(self) -> bool:
        """Return a boolean indicating if JOSE objects in this context must
        be validated.
        """
        return True