from typing import Any
from typing import Self

import pydantic


class ASN1BaseModel(pydantic.BaseModel):

    @classmethod
    def model_validate_asn(cls, obj: Any) -> Self:
        raise NotImplementedError