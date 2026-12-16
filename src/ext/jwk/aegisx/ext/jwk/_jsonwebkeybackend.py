import hmac
from typing import get_args
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.ciphers.modes import CBC

from aegisx.bases import CryptographyBackend
from aegisx.protocols import IRandomGenerator
from aegisx.core.random import RandomGenerator
from aegisx.ext.jwa import AESEncryptionAlgorithm
from aegisx.ext.jwa import JSONWebAlgorithm
from .models import EncryptionResult
from .types import SigningPrivateKeyTypes
from .types import SigningPublicKeyTypes
if TYPE_CHECKING:
    from .models import JSONWebKey


__all__: list[str] = ['JSONWebKeyBackend']


class JSONWebKeyBackend(CryptographyBackend['JSONWebKey', JSONWebAlgorithm, EncryptionResult]):

    def __init__(self, random: IRandomGenerator | None = None):
        self.random = random or RandomGenerator() # type: ignore

    def decrypt_sync(self, k: 'JSONWebKey', c: EncryptionResult) -> bytes:
        assert c.iv
        assert c.tag
        assert isinstance(c.enc, AESEncryptionAlgorithm)
        aad = c.aad or b''
        tag = c.tag or b''
        iv = c.iv or b''
        alg = c.enc
        match c.enc.mode:
            case 'CBC':
                al = len(aad).to_bytes(8, 'big')
                key = k.raw()
                mac_key, enc_key = [
                    key[i:i+int(len(key)/2)]
                    for i in range(0, len(key), int(len(key)/ 2))
                ]

                hasher = hmac.new(mac_key, None, alg.digestmod())
                hasher.update(aad)
                hasher.update(c.iv)
                hasher.update(c.ct)
                hasher.update(al)
                if not hmac.compare_digest(hasher.digest(), tag):
                    raise NotImplementedError

                decryptor = Cipher(AES(enc_key), mode=CBC(iv)).decryptor()
                pt = decryptor.update(c.ct) + decryptor.finalize()

                # 3. The value E is decrypted and the PKCS #7 padding is checked and
                #    removed.  The value IV is used as the Initialization Vector.
                #    The value ENC_KEY is used as the decryption key.
                unpadder = padding.PKCS7(AES.block_size).unpadder() # type: ignore
                pt = unpadder.update(pt) + unpadder.finalize()
            case 'GCM':
                e = AESGCM(k.raw())
                pt = e.decrypt(c.iv, c.ct + c.tag, c.aad)
        return pt

    def encrypt_sync(
        self,
        k: 'JSONWebKey',
        pt: bytes,
        alg: JSONWebAlgorithm,
        aad: bytes | None
    ) -> EncryptionResult:
        assert k.is_private()
        assert k.is_symmetric()
        # In RFC 7518 all content encryption algorithms are AES.
        assert isinstance(alg, AESEncryptionAlgorithm)
        match alg.mode:
            case 'CBC':
                # 1. The secondary keys MAC_KEY and ENC_KEY are generated from
                #    the input key K as follows.  Each of these two keys is an
                #    octet string. MAC_KEY consists of the initial MAC_KEY_LEN
                #    octets of K, in order. ENC_KEY consists of the final
                #    ENC_KEY_LEN octets of K, in order.
                key = k.raw()
                mac_key, enc_key = [
                    key[i:i+int(len(key)/2)]
                    for i in range(0, len(key), int(len(key)/ 2))
                ]

                # 2. The IV used is a 128-bit value generated randomly or
                #    pseudorandomly for use in the cipher.
                iv = self.random.token_bytes(alg.iv)

                # 3. The plaintext is CBC encrypted using PKCS #7 padding
                #     using ENC_KEY as the key and the IV.  We denote the
                #     ciphertext output from this step as [ct].
                encryptor = Cipher(AES(enc_key), mode=CBC(iv)).encryptor()
                padder = padding.PKCS7(AES.block_size).padder() # type: ignore
                pt = padder.update(pt) + padder.finalize()
                ct = encryptor.update(pt) + encryptor.finalize()

                # 4. The octet string AL is equal to the number of bits in
                #    the Additional Authenticated Data A expressed as a
                #    64-bit unsigned big-endian integer.
                al = len(aad or b'').to_bytes(8, 'big')

                # 5. A message Authentication Tag T is computed by applying
                #    HMAC [RFC2104] to the following data, in order: the
                #    Additional Authenticated Data A, the Initialization Vector IV,
                #    the ciphertext [ct] computed in the previous step, and
                #    the octet string AL defined above.
                hasher = hmac.new(mac_key, None, alg.digestmod())
                hasher.update(aad or b'')
                hasher.update(iv)
                hasher.update(ct)
                hasher.update(al)
                tag = hasher.digest()
                result = EncryptionResult(enc=alg, ct=ct, aad=aad, tag=tag, iv=iv)
            case 'GCM':
                iv = self.random.token_bytes(alg.iv)
                cipher = AESGCM(k.raw())
                result = cipher.encrypt(iv, pt, aad)
                ct, tag = result[:len(result) -16], result[-16:]
                result = EncryptionResult(enc=alg, ct=ct, aad=aad, tag=tag, iv=iv)
        return result

    def sign_sync(
        self,
        k: 'JSONWebKey',
        message: bytes,
        alg: JSONWebAlgorithm
    ) -> bytes:
        assert not k.is_opaque()
        assert isinstance(k.impl, get_args(SigningPrivateKeyTypes))
        return alg.postprocess_signature(k.impl.sign(alg.preprocess_payload(message), *alg))

    async def sign_async(
        self,
        k: 'JSONWebKey',
        message: bytes,
        alg: JSONWebAlgorithm
    ) -> bytes:
        return self.sign_sync(k, message, alg=alg)

    def verify_sync(
        self,
        k: 'JSONWebKey', 
        signature: bytes,
        message: bytes,
        alg: JSONWebAlgorithm
    ) -> bool:
        assert not k.is_opaque()
        assert isinstance(k.impl, get_args(SigningPublicKeyTypes))
        try:
            k.impl.verify(alg.preprocess_signature(signature), message, *alg)
            return True
        except InvalidSignature:
            return False

    async def verify_async(
        self,
        k: 'JSONWebKey', 
        signature: bytes,
        message: bytes,
        alg: JSONWebAlgorithm
    ) -> bool:
        return self.verify_sync(k, signature, message, alg=alg)

    def wrap(
        self,
        k: 'JSONWebKey',
        cek: bytes,
        *,
        alg: JSONWebAlgorithm,
        enc: JSONWebAlgorithm | None = None,
        aad: bytes = b''
    ) -> EncryptionResult:
        """Wrap a symmetric CEK (or directly seal plaintext for integrated HPKE)
        for recipient key `k` using `alg`.
        """
        if alg.is_direct() or alg.is_direct_key_agreement():
            raise ValueError(
                f'Algorithm {alg} uses direct encryption or direct key agreement '
                'and cannot wrap a CEK.'
            )
        match k.kty:
            case 'RSA':
                k.impl.encrypt(cek, *alg)
            case 'EC' | 'OKP':
                assert alg.is_key_agreement()
                raise NotImplementedError
            case 'oct':
                assert not alg.is_key_agreement()
                raise NotImplementedError
            case 'AKP':
                assert not alg.is_key_agreement()
                raise NotImplementedError