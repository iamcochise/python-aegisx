from typing import Protocol

from ._idecrypter import IDecrypter
from ._iencrypter import IEncrypter


class IEncrypterDecrypter(IEncrypter, IDecrypter, Protocol):
    pass