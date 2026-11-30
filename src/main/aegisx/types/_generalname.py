import ipaddress
from typing import cast
from typing import Annotated
from typing import Any

import pydantic
from libcanonical.types import HTTPResourceLocator
from pyasn1_modules import rfc2459

from ._x500name import X500Name


__all__: list[str] = ['GeneralNameAnnotation']


def parse_rfc5280_generalname(
    name: rfc2459.GeneralName
) -> X500Name | ipaddress.IPv4Address | HTTPResourceLocator | str | None:
    if not name.isValue: # type: ignore
        return None
    v, t  = cast(Any, name.getComponent()), cast(str, name.getName()) # type: ignore
    result = ...
    match t:
        case 'otherName':
            raise NotImplementedError
        case 'rfc822Name':
            raise NotImplementedError
        case 'dNSName':
            raise NotImplementedError
        case 'x400Address':
            raise NotImplementedError
        case 'directoryName':
            result = X500Name.fromasn(v)
        case 'ediPartyName':
            raise NotImplementedError
        case 'uniformResourceIdentifier':
            raise NotImplementedError
        case 'iPAddress':
            raise NotImplementedError
        case 'registeredID':
            raise NotImplementedError
        case _:
            raise NotImplementedError

    assert result != ...
    return result


GeneralNameAnnotation = Annotated[
    X500Name | HTTPResourceLocator | ipaddress.IPv4Address | str | None,
    pydantic.BeforeValidator(parse_rfc5280_generalname)
]