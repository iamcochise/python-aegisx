import pydantic


class TokenError(pydantic.BaseModel):
    claim: str | None
    message: str