from typing import Literal
from typing import Sequence

from cryptography import x509


_ReasonLiteral = Literal[
    'invalid', # is not a chain at all
    'invalid_duplicates', # chain contains duplicates
    'invalid_issuer', # issuer lacked required extensions to be a CA
    'invalid_ca', # signer is not a CA
    'invalid_basic_constraints', # the basic constraints were not marked as critical
    'length_exceeded', # path length is exceeded
    'key_usage_required', # the X.509 key usage extension was not present.
    'key_usage_forbidden', # the X.509 key usage extension was present, but given usage not allowed.
    'key_usage_not_critical', # the X.509 key usage extension was not marked as critical
    'key_mismatch', # the given key for the leaf certificate does not match.
    'malformed_issuer', # malformed certificate for issuer
]


class InvalidCertificateChain(ValueError):

    @property
    def certs(self):
        return self._certs

    @property
    def message(self):
        return self._message

    @property
    def reason(self) -> _ReasonLiteral:
        return self._reason # type: ignore

    def __init__(
        self,
        reason: _ReasonLiteral,
        message: str,
        certs: Sequence[x509.Certificate]
    ):
        self._certs = list(certs)
        self._message = message
        self._reason = reason