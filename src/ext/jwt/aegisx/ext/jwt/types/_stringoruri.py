from typing import Annotated
from typing import Union

import pydantic
from libcanonical.types import HTTPResourceLocator


# A JSON string value, with the additional requirement that while
# arbitrary string values MAY be used, any value containing a ":"
# character MUST be a URI [RFC3986].  StringOrURI values are
# compared as case-sensitive strings with no transformations or
# canonicalizations applied.
def validate_string_or_uri(
    v: HTTPResourceLocator | str
):
    if not isinstance(v, HTTPResourceLocator) and str.count(v, ':') > 0:
        # TODO: fails with URIs other than that use the HTTP protocol.
        raise ValueError("Must be an URI or a string not containing a colon.")
    return v


StringOrURI = Annotated[
    Union[
        HTTPResourceLocator,
        str
    ],
    pydantic.AfterValidator(validate_string_or_uri)
]