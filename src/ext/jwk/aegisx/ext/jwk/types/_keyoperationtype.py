from typing import Iterable
from typing import Literal


KeyOperationType = Literal[
    'sign',
    'verify',
    'encrypt',
    'decrypt',
    'wrapKey',
    'unwrapKey',
    'deriveKey',
    'deriveBits'
]


KeyOperationTypeIterable = Iterable[KeyOperationType]