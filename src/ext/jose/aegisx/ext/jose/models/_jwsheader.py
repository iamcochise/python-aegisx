from ._jwsprotectedheader import JWSProtectedHeader


class JWSHeader(JWSProtectedHeader):
    __protected__ = False