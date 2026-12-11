import functools
import struct
from typing import Any
from typing import Union
from typing import TYPE_CHECKING

from Crypto.Hash import KMAC256
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric import x448
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash

from aegisx.types import SymmetricEncryptionKey
from ._derivedkey import DerivedKey
if TYPE_CHECKING:
    from aegisx.ext.jwa import JSONWebAlgorithm
    from aegisx.ext.jwa.bases import KeyAgreementAlgorithm


class SharedKeyDeriver:

    @functools.singledispatchmethod
    def derive(
        self,
        k: ec.EllipticCurvePrivateKey | x448.X448PrivateKey | x25519.X25519PrivateKey | mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey | mlkem.MLKEM768PublicKey | mlkem.MLKEM1024PublicKey,
        *args: Any,
        **kwargs: Any
    ) -> DerivedKey:
        raise NotImplementedError(f'{type(k).__name__} can not be used for key agreement.')

    @derive.register
    def _derive_ec(self, k: ec.EllipticCurvePrivateKey, *args: Any, **kwargs: Any):
        return self.derive_ecdh(k, *args, **kwargs)

    @derive.register
    def _derive_ed(self, k: x448.X448PrivateKey | x25519.X25519PrivateKey, *args: Any, **kwargs: Any):
        return self.derive_ecdh(k, *args, **kwargs)

    @derive.register
    def _decapsulate_mlkem768(self, k: mlkem.MLKEM768PrivateKey, *args: Any, **kwargs: Any):
        return self.decapsulate(k, *args, **kwargs)

    @derive.register
    def _decapsulate_mlkem1024(self, k: mlkem.MLKEM1024PrivateKey, *args: Any, **kwargs: Any):
        return self.decapsulate(k, *args, **kwargs)

    @derive.register
    def _encapsulate_mlkem768(self, k: mlkem.MLKEM768PublicKey, *args: Any, **kwargs: Any):
        return self.encapsulate(k, *args, **kwargs)

    @derive.register
    def _encapsulate_mlkem1024(self, k: mlkem.MLKEM1024PublicKey, *args: Any, **kwargs: Any):
        return self.encapsulate(k, *args, **kwargs)

    def derive_ecdh( # type: ignore
        self,
        k: ec.EllipticCurvePrivateKey | x448.X448PrivateKey | x25519.X25519PrivateKey,
        p: ec.EllipticCurvePublicKey | x448.X448PublicKey | x25519.X25519PublicKey,
        alg: 'KeyAgreementAlgorithm',
        enc: 'JSONWebAlgorithm',
        wrp: Union['JSONWebAlgorithm', None],
        apv: bytes | None = None,
        apu: bytes | None = None
    ) -> DerivedKey:
        match alg.can_wrap(): # TODO: replace this with is_direct()
            case False:
                # In Direct Key Agreement mode, the output of the Concat KDF MUST be a
                # key of the same length as that used by the "enc" algorithm.  In this
                # case, the empty octet sequence is used as the JWE Encrypted Key value.
                # The "alg" (algorithm) Header Parameter value "ECDH-ES" is used in the
                # Direct Key Agreement mode.
                algorithm_id = str(enc)
                l = enc.keysize()
            case True:
                # In Key Agreement with Key Wrapping mode, the output of the Concat KDF
                # MUST be a key of the length needed for the specified key wrapping
                # algorithm.  In this case, the JWE Encrypted Key is the CEK wrapped
                # with the agreed-upon key.
                assert wrp is not None
                algorithm_id = str(wrp)
                l = wrp.keysize()
        assert l is not None
        otherinfo = struct.pack('>I', len(algorithm_id))
        otherinfo += str.encode(algorithm_id, 'utf-8')

        # PartyUInfo - The PartyVInfo value is of the form Datalen || Data, where Data
        # is a variable-length string of zero or more octets, and Datalen is a
        # fixed-length, big-endian 32-bit counter that indicates the length (in octets)
        # of Data.  If an "apv" (agreement PartyVInfo) Header Parameter is present, Data
        # is set to the result of base64url decoding the "apv" value and Datalen is set
        # to the number of octets in Data.  Otherwise, Datalen is set to 0 and Data is
        # set to the empty octet sequence.
        apu = apu if apu else b''
        otherinfo += struct.pack('>I', len(apu))
        otherinfo += apu

        # PartyVInfo - The PartyUInfo value is of the form Datalen || Data, where Data
        # is a variable-length string of zero or more octets, and Datalen is a
        # fixed-length, big-endian 32-bit counter that indicates the length (in octets)
        # of Data.  If an "apu" (agreement PartyUInfo) Header Parameter is present,
        # Data is set to the result of base64url decoding the "apu" value and Datalen is
        # set to the number of octets in Data.  Otherwise, Datalen is set to 0 and Data
        # is set to the empty octet sequence.
        apv = apv if apv else b''
        otherinfo += struct.pack('>I', len(apv))
        otherinfo += apv

        if isinstance(k, ec.EllipticCurvePrivateKey): # type: ignore
            assert isinstance(p, ec.EllipticCurvePublicKey)
            s = k.exchange(ec.ECDH(), p)
        else:
            assert isinstance(k, (x448.X448PrivateKey, x25519.X25519PrivateKey))
            assert isinstance(p, (x448.X448PublicKey, x25519.X25519PublicKey))
            s = k.exchange(p) # type: ignore

        kdf = ConcatKDFHash(
            algorithm=hashes.SHA256(),
            length=l,
            otherinfo=otherinfo
        )
        return DerivedKey(s=SymmetricEncryptionKey(kdf.derive(s)), ct=None)

    def decapsulate( # type: ignore
        self,
        k: mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey,
        p: bytes,
        *,
        enc: 'JSONWebAlgorithm',
        wrp: Union['JSONWebAlgorithm', None],
        **_: Any
    ) -> DerivedKey:
        match wrp:
            case None:
                l = enc.keysize()
            case _:
                l = wrp.keysize()
        assert l is not None
        s = k.decapsulate(p)
        kmac = KMAC256.new(key=s, data=b'', mac_len=l, custom=b'')
        return DerivedKey(s=SymmetricEncryptionKey(kmac.digest()), ct=p)

    def encapsulate( # type: ignore
        self,
        k: mlkem.MLKEM768PublicKey | mlkem.MLKEM1024PublicKey,
        enc: 'JSONWebAlgorithm',
        *,
        wrp: Union['JSONWebAlgorithm', None],
        apv: bytes | None = None,
        apu: bytes | None = None,
        **_: Any
    ) -> DerivedKey:
        if apv:
            raise NotImplementedError('ML-KEM does not support PartyVInfo')
        if apu:
            raise NotImplementedError('ML-KEM does not support PartyUInfo')
        match wrp:
            case None:
                l = enc.keysize()
            case _:
                l = wrp.keysize()
        assert l is not None
        s, ct = k.encapsulate()

        # In Direct Key Agreement mode, the output of the KDF MUST have the key
        # length required by the content encryption algorithm used by the COSE_Encrypt
        # structure.  In Key Agreement with Key Wrap mode, the output of the KDF MUST
        # have the key length required by the key wrap algorithm selected by the
        # recipient algorithm.  For the algorithms defined in this specification,
        # the KDF output length is 128 bits for ML-KEM-512+A128KW, 192 bits for
        # ML-KEM-768+A192KW, and 256 bits for ML-KEM-1024+A256KW [...]
        kmac = KMAC256.new(key=s, data=b'', mac_len=l, custom=b'')
        return DerivedKey(s=SymmetricEncryptionKey(kmac.digest()), ct=ct)