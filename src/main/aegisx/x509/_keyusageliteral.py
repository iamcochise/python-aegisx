from typing import Literal


#: A :class:`typing.Literal` instance specifying the nine allowed ``keyUsage``
#: values from :rfc:`5280`.
KeyUsageLiteral = Literal[
    'digitalSignature',
    'contentCommitment',
    'keyEncipherment',
    'dataEncipherment',
    'keyAgreement',
    'keyCertSign',
    'crlSign',
    'encipherOnly',
    'decipherOnly',
]