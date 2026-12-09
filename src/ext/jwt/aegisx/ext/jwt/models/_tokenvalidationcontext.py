import datetime
import functools
import re
from typing import cast
from typing import Any
from typing import Generic
from typing import Literal
from typing import TypeVar
from typing import TYPE_CHECKING

import pydantic

from ._basetokenvalidationcontext import BaseTokenValidationContext
from ._claimspec import ClaimSpec
from ._nulltokenvalidationcontext import NullTokenValidationContext
from ._tokenerror import TokenError
from ._tokenvalidationprofile import TokenValidationProfile
if TYPE_CHECKING:
    from ._jsonwebtoken import JSONWebToken


T = TypeVar('T', bound='JSONWebToken', default='JSONWebToken')


class TokenValidationContext(pydantic.BaseModel, BaseTokenValidationContext, Generic[T]):
    #: An aware :class:`datetime.datetime` object. Default is the current date/time
    #: as UTC.
    now: pydantic.AwareDatetime = pydantic.Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )

    #: A list of :class:`TokenError` instances that were raised during the lifecycle
    #: of this :class:`TokenValidationContext`.
    errors: list[TokenError] = pydantic.Field(
        default_factory=lambda: cast(list[TokenError], [])
    )

    #: The syntactically valid :class:`JSONWebToken` that was decoded and deserialized
    #: in the lifecycle of this :class:`TokenValidationContext`. If :attr:`token` is
    #: ``None``, then the JWT could not be decoded/deserialized.
    token: T | None = pydantic.Field(
        default=None
    )

    #: The :class:`TokenValidationProfile` that is enforced while validating
    #: a JWT within this context.
    profile: Any = pydantic.Field()

    #: A boolean indicating if the JWT is valid.
    valid: bool = pydantic.Field(
        default=False
    )

    @functools.cached_property
    def leeway(self):
        return datetime.timedelta(seconds=self.profile.max_clock_skew)

    @pydantic.field_validator('profile', mode='after')
    @classmethod
    def _validate_profile(cls, v: Any) -> TokenValidationProfile[Any]:
        if not isinstance(v, TokenValidationProfile):
            raise ValueError('Profile must be (a subclass of) TokenValidationProfile')
        return cast(TokenValidationProfile[Any], v)

    def inspect(
        self,
        token: bytes | str | dict[str, Any]
    ) -> T:
        """Inspect the encoded JWT without running validation, only validating
        the schema.
        """
        return cast(TokenValidationProfile[Any], self.profile)\
            .adapter.validate_python(
                token,
                by_alias=True,
                context=NullTokenValidationContext(),
                extra='allow'
            )

    def is_valid(self) -> bool:
        """Return ``True`` if the JWT validated by this context is valid."""
        return self.valid

    def reject(
        self,
        message: str,
        claim: str | None = None
    ):
        error = TokenError(message=message, claim=claim)
        if error not in self.errors:
            self.errors.append(error)

    def validate_aud(self, token: T):
        if not token.aud and self.profile.audience:
            self.reject('Token must specify an audience using the "aud" claim.', claim='aud')
        elif token.aud and not self.profile.audience:
            self.reject('The "aud" claim must not be present.', claim='aud')
        elif not token.aud and not self.profile.audience:
            # Notihing to do.
            pass
        elif not (token.aud & self.profile.audience):
            self.reject('The audience specified by the token is not accepted.', claim='aud')

    def validate_claims(self, token: T):
        self.validate_required(token)
        self.validate_sub(token)
        self.validate_aud(token)
        self.validate_exp(token)
        self.validate_iat(token)
        self.validate_iss(token)
        self.validate_nbf(token)
        self.validate_max_age(token)

    def validate_exp(self, token: T):
        if token.exp and token.exp <= (self.now - self.leeway):
            self.reject("The token is expired.", claim='exp')

    def validate_iat(self, token: T):
        if token.iat and token.iat > (self.now + self.leeway):
            self.reject(f"Token can not be issued from the future {token.iat.isoformat()}", claim='nbf')

    def validate_iss(self, token: T):
        if not token.iss and self.profile.issuer:
            self.reject('The "iss" claim is required.', claim='iss')
        elif not self.profile.is_accepted_issuer(token.iss):
            self.reject(f'Token issuer not allowed: {token.iss}')
        else:
            assert self.profile.issuer is None

    def validate_max_age(self, token: T):
        if self.profile.max_age is not None:
            if not token.iat:
                self.reject('The "iat" claim is required', claim='iat')
                return
            # At this point, the "iat" claim is validated to hold a value
            # less than the current date and time.
            assert token.iat <= (self.now + self.leeway)
            age = self.now - (token.iat + self.leeway)
            if age > self.profile.max_age:
                self.reject('The token is too old.', claim='iat')

    def validate_nbf(self, token: T):
        if token.nbf and token.nbf > (self.now + self.leeway):
            self.reject(f"Token can not be used prior to {token.nbf.isoformat()}", claim='nbf')

    def validate_required(self, token: T):
        fields = type(token).model_fields
        for name, spec in cast(dict[str, ClaimSpec | None], self.profile.claims or {}).items():
            if spec is None or spec.essential is False:
                continue
            if name in fields:
                v = getattr(token, name)
            else:
                v = token.claims.get(name)
            if v is None:
                self.reject(f'The "{name}" claim must be present."', claim=name)

    def validate_sub(self, token: T):
        if not self.profile.subjects:
            return
        if self.profile.subjects and not token.sub:
            self.reject('The "sub" claim is required.', claim='sub')
            return
        for spec in self.profile.subjects:
            if isinstance(spec, str) and str(spec) == str(token.sub):
                break
            elif isinstance(spec, re.Pattern) and spec.match(token.sub): # type: ignore
                break
        else:
            self.reject('The subject specified in the "sub" claim is not accepted.', claim='sub')

    def validate_token(
        self,
        token: bytes | str | dict[str, Any],
        extra: Literal['allow', 'forbid'] = 'forbid'
    ):
        self.token = self.inspect(token)
        try:
            cleaned_token = self.profile.adapter.validate_python(
                token,
                context=self,
                extra=extra
            )
            self.profile.validate_token(cleaned_token, self)
            self.valid = not self.errors
        except pydantic.ValidationError:
            raise
        return cleaned_token