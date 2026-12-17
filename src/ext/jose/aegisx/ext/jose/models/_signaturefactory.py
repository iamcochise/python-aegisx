from typing import Any
from typing import Literal
from typing import Union
from typing import TYPE_CHECKING

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.models import JSONWebKey
from ._signature import Signature
from aegisx.ext.jose.types import JOSEMediaType
from aegisx.ext.jose.types import JWSHeaderName
from aegisx.ext.jose.types import JWSHeaderParameters
from ._josevalidationcontext import JOSEValidationContext
if TYPE_CHECKING:
    from ._multisignature import MultiSignature


class SignatureFactory:
    """A factory class to instantiate a new :class:`MultiSignature`
    object.

    Args:
        params (set): set of :class:`~aegisx.ext.jose.types.JWSHeaderName`
            indicating the parameters that the factory must set on the JWS
            Protected Header.
        encode (bool): a boolean indicating if the payload of the JWS must
            be base64-encoded. Defaults to ``True``.
        typ (str): specifies the type of payload for which signatures are
            created.
    """

    def __init__(
        self,
        params: set[JWSHeaderName] | None = None,
        encode: bool = True,
        typ: str | None = None
    ):
        self.encode = encode
        self.params = params or set()
        if self.encode is False:
            self.params.add('b64')
        if typ is not None:
            typ = JOSEMediaType.fromstring(typ)
        self.typ = typ

    def new(
        self,
        key: JSONWebKey,
        protected: dict[str, Any] | None = None,
        *,
        unprotected: JWSHeaderParameters | None = None,
        alg: JSONWebAlgorithm | None = None,
        jws: Union['MultiSignature', None] = None,
        context: JOSEValidationContext | None = None,
        content_type: Literal['JWT', 'JOSE', 'JOSE+JSON'] | str | None = None,
        envelope_type: str | None = None
    ) -> Signature:
        unprotected = unprotected or {}
        protected = {**self.get_parameters(key), **(protected or {})}
        if unprotected and (conflicting := unprotected.keys() & protected.keys()):
            raise ValueError(
                'Unprotected header parameters can not overwrite protected '
                f'header parameters: {str.join(",", sorted(conflicting))}.'
            )
        if unprotected:
            assert not unprotected.keys() & protected.keys()
            protected = {k: v for k, v in protected.items() if k not in unprotected}

        params: dict[str, Any] = {'protected': protected}
        if unprotected:
            params.update({'header': unprotected})

        if typ := (envelope_type or self.typ):
            assert isinstance(typ, JOSEMediaType)
            protected.setdefault('typ', typ)
        if content_type:
            protected.setdefault('cty', JOSEMediaType.fromstring(content_type))

        # Infer critical from non-standard parameters.
        non_standard = set(protected.keys()) - Signature.__parameters__
        if non_standard:
            crit = protected.setdefault('crit', set())
            crit.update(non_standard)
        if jws:
            raise NotImplementedError
        if (alg := alg or protected.get('alg') or key.alg) is None:
            raise TypeError(
                'The "alg" header parameter must be specified using the '
                '"alg" argument or be specified by the JSON Web key "jwk".'
            )
        protected['alg'] = str(alg)
        sig = Signature.model_validate(params)
        if jws is not None:
            jws.validate_signature(sig)
        return sig

    def get_parameters(self, key: JSONWebKey) -> JWSHeaderParameters:
        """Return a :class:`JWSHeaderParameters` instance holding
        the header parameters.
        """
        params = JWSHeaderParameters()
        if 'kid' in self.params:
            params['kid'] = key.kid
        if 'jwk' in self.params:
            if key.is_symmetric():
                raise ValueError(
                    'Can not add a symmetric JSON Web Key to the "jwk" '
                    'header parameter, as it would leak the private key '
                    'material.'
                )
            if not key.is_public():
                key = key.as_public()
            assert key.is_public()
            params['jwk'] = key.dump()
        if 'x5u' in self.params and key.x5u:
            params['x5u'] = key.x5u
        if 'x5c' in self.params and key.x5c:
            params['x5c'] = key.x5c
        if 'x5t' in self.params and key.x5t:
            params['x5t'] = key.x5t
        if 'x5t#S256' in self.params and key.x5t_sha256:
            params['x5t_s256'] = key.x5t_sha256
        return params