import datetime
import inspect
import re
import types
from typing import cast
from typing import get_args
from typing import get_origin
from typing import Any
from typing import Generic
from typing import TypeVar
from typing import Union
from typing import TYPE_CHECKING

import pydantic
from libcanonical.types import DomainName
from libcanonical.types import EmailAddress

from aegisx.ext.jwt.types import StringOrURI
from ._claimspec import ClaimSpec
from ._jsonwebtoken import JSONWebToken
if TYPE_CHECKING:
    from ._tokenvalidationcontext import TokenValidationContext


T = TypeVar('T', bound=JSONWebToken, default=JSONWebToken)


class TokenValidationProfile(pydantic.BaseModel, Generic[T]):
    """Defines a validation profile for a JSON Web Token (JWT). Supported claims are
    those in :rfc:`7519`.

    .. code:: python

        from aegisx.ext import jwt

        # Create a profile that only accepts a specific issuer.
        profile = jwt.TokenValidationProfile(issuer='https://github.com')
        token = jwt.create({'iss': 'https://bitbucket.com'})

        # Raises an exception
        jwt.parse(token.encode(), profile=profile)

    To support additional claims :class:`TokenValidationProfile` can be
    subclassed, for example for use with OpenID claims:

    .. code:: python

        from aegisx.ext import jwt

        # Create a subclass that checks the email_verified claim in an
        # OpenID Connect ID Token.

        class OIDCToken(jwt.JSONWebToken):
            email_verified: bool | None = None


        class OIDCValidationProfile(jwt.TokenValidationProfile[OIDCToken]):
            email_verified: bool = True

            def validate_token(
                self,
                token: OIDCToken,
                context: jwt.TokenValidationContext
            ):
                if token.email_verified is not self.email_verified:
                    context.reject(
                        'A verified e-mail adress is required.',
                        claim='email_verified'
                    )

        profile = OIDCValidationProfile(email_verified=True, kind=OIDCToken)
        token = jwt.create({'email_verified': False}, extra='allow')

        # Raises an exception
        jwt.parse(token.encode(), profile=profile)
    """
    model_config = {
        'arbitrary_types_allowed': True,
        'extra': 'forbid'
    }

    #: Kind of JWT that this profile accepts. Defaults to :class:`JSONWebToken`. If the
    #: input is a :class:`types.UnionType` (e.g. ``Union[JSONWebToken | SubclassOfJSONWebToken]``),
    #: then all members must be either :class:`JSONWebToken` or a subclass.
    kind: type[JSONWebToken] | types.UnionType = pydantic.Field(
        default=JSONWebToken
    )

    #: A :class:`str` or :class:`re.Pattern` instance specifying the accepted ``iss`` values.
    #: A string requires an exact, case-sensitive match.
    issuer: EmailAddress | str | re.Pattern[str] | None = pydantic.Field(
        default=None
    )

    #: A :class:`set` specifying the expected audience. Must be
    #: ``None`` or non-empty. If :attr:`audience` is an empty set,
    #: it specifies that no audience is accepted.
    audience: set[EmailAddress | str | re.Pattern[str]] | None = pydantic.Field(
        default=None,
        min_length=1
    )

    #: Specifies the allowed subjects in the ``sub`` claim. If :attr:`subjects`
    #: is an empty set, it specifies that no subject is accepted.
    subjects: set[EmailAddress | StringOrURI | re.Pattern[str]] | None = pydantic.Field(
        default=None
    )

    #: Specifies trusted domain names. These are trusted for all claims (like ``iss``, ``aud``),
    #: but lex specialis applies: the more specific rule supersedes. So if :attr:`issuer`
    #: is not ``None``, it can not be abrogated by :attr:`trusted_domains`. If
    #: :attr:`trusted_domains` is an empty set, it specifies that no domain is accepted.
    trusted_domains: set[DomainName] | None = pydantic.Field(
        default=None
    )

    #: Specifies the maximum allowance for clock skew, in seconds. Defaults to
    #: 10 seconds.
    max_clock_skew: int = pydantic.Field(
        default=10,
        ge=0
    )

    #: The maximum age of a token, in seconds.
    max_age: datetime.timedelta | None = pydantic.Field(
        default=None,
        ge=0
    )

    #: A dictionary mapping specifying the claims that may or must be present on a token.
    #: Each key is a string pointing to a claim name, and may hold ``None`` or a
    #: :class:`ClaimSpec` instance. The value ``None`` indicates that a claim **may**
    #: be present, even if :class:`JSONWebToken` (or its subclass) does not define
    #: the claim. Alternatively, the :class:`ClaimSpec` instance may be provided for
    #: more granular control.
    claims: dict[str, None | ClaimSpec] | None = pydantic.Field(
        default=None
    )

    @pydantic.field_validator('kind', mode='before')
    @classmethod
    def _preprocess_kind(
        cls: type['TokenValidationProfile[T]'],
        v: Any
    ) -> type[JSONWebToken] | types.UnionType:
        if inspect.isclass(v):
            if not issubclass(v, JSONWebToken):
                raise ValueError('Type must be a subclass of JSONWebToken')
        elif get_origin(v) in {types.UnionType, Union}:
            classes = get_args(v)
            if not all([inspect.isclass(x) and issubclass(x, JSONWebToken) for x in classes]):
                raise ValueError("All types must be subclasses of JSONWebToken")
        return v

    @property
    def adapter(self) -> pydantic.TypeAdapter[T]:
        return cast(pydantic.TypeAdapter[T], pydantic.TypeAdapter(self.kind)) # type: ignore

    def is_accepted_issuer(self, issuer: str):
        """Return ``True`` if the given `issuer` is accepted by the profile."""
        if not self.issuer:
            return True
        if isinstance(self.issuer, str):
            return self.issuer == issuer
        else:
            assert isinstance(self.issuer, re.Pattern)
            return bool(self.issuer.match(issuer))

    def validate_token(
        self,
        token: T,
        context: 'TokenValidationContext[T]',
    ) -> None:
        pass