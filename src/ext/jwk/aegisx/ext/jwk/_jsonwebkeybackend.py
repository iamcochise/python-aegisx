import hmac
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.ciphers.modes import CBC
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from libcanonical.types import Base64

from aegisx.bases import CryptographyBackend
from aegisx.types import Undecryptable
from aegisx.protocols import IRandomGenerator
from aegisx.core.random import RandomGenerator
from aegisx.ext.jwa import AESContentEncryptionAlgorithm
from aegisx.ext.jwa import AESKeyEncryptionAlgorithm
from aegisx.ext.jwa import AESKeyWrapAlgorithm
from aegisx.ext.jwa import ContentEncryptionAlgorithm
from aegisx.ext.jwa import DirectEncryption
from aegisx.ext.jwa import KeyEncryptionAlgorithm
from aegisx.ext.jwa import KeyAgreementAlgorithm
from aegisx.ext.jwa import KeyAgreementWithWrappingAlgorithm
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwa import RSAKeyEncryptionAlgorithm
from aegisx.ext.jwa.utils import SharedKeyDeriver
from .models import EncryptionResult
if TYPE_CHECKING:
    from .models import JSONWebKey


__all__: list[str] = ['JSONWebKeyBackend']


class JSONWebKeyBackend(CryptographyBackend['JSONWebKey', JSONWebAlgorithm, EncryptionResult]):
    deriver: SharedKeyDeriver = SharedKeyDeriver()

    def __init__(self, random: IRandomGenerator | None = None):
        self.random = random or RandomGenerator() # type: ignore

    def decrypt_sync(self, k: 'JSONWebKey', c: EncryptionResult) -> bytes:
        assert isinstance(c.enc, (AESKeyEncryptionAlgorithm, AESContentEncryptionAlgorithm))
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

                d = alg.hmac(mac_key, [aad, iv, c.ct, al])
                if not hmac.compare_digest(d, tag):
                    raise Undecryptable

                decryptor = Cipher(AES(enc_key), mode=CBC(iv)).decryptor()
                with Undecryptable.catch():
                    pt = decryptor.update(c.ct) + decryptor.finalize()

                # 3. The value E is decrypted and the PKCS #7 padding is checked and
                #    removed.  The value IV is used as the Initialization Vector.
                #    The value ENC_KEY is used as the decryption key.
                unpadder = padding.PKCS7(AES.block_size).unpadder() # type: ignore
                pt = unpadder.update(pt) + unpadder.finalize()
            case 'GCM':
                e = AESGCM(k.raw())
                with Undecryptable.catch():
                    pt = e.decrypt(iv, c.ct + tag, c.aad)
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
        assert isinstance(alg, (AESContentEncryptionAlgorithm, AESKeyEncryptionAlgorithm))
        # In RFC 7518 all content encryption algorithms are AES.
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
                iv = alg.iv(self.random)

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
                tag = alg.hmac(mac_key, [aad or b'', iv, ct, al])
                result = EncryptionResult(enc=alg, ct=ct, aad=aad, tag=tag, iv=iv)
            case 'GCM':
                iv = alg.iv(self.random)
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
        return alg.postprocess_signature(k.impl.sign(alg.preprocess_payload(message), *alg))

    async def sign_async(
        self,
        k: 'JSONWebKey',
        message: bytes,
        alg: JSONWebAlgorithm
    ) -> bytes: # pragma: no cover
        return self.sign_sync(k, message, alg=alg)

    def verify_sync(
        self,
        k: 'JSONWebKey', 
        signature: bytes,
        message: bytes,
        alg: JSONWebAlgorithm
    ) -> bool:
        try:
            k.impl.verify(alg.preprocess_signature(signature), message, *alg)
            return True
        except (InvalidSignature, ValueError):
            # ValueError can occur when the the signature is an empty byte-sequence.
            return False

    async def verify_async(
        self,
        k: 'JSONWebKey', 
        signature: bytes,
        message: bytes,
        alg: JSONWebAlgorithm
    ) -> bool: # pragma: no cover
        return self.verify_sync(k, signature, message, alg=alg)

    def unwrap(
        self,
        k: 'JSONWebKey',
        c: EncryptionResult,
        alg: JSONWebAlgorithm | None = None
    ) -> bytes:
        alg = alg or c.enc
        if isinstance(alg, RSAKeyEncryptionAlgorithm):
            with Undecryptable.catch():
                pt = k.impl.decrypt(c.ct, *alg)
        elif isinstance(alg, AESKeyEncryptionAlgorithm):
            pt = self.decrypt(k, c)
        elif isinstance(alg, AESKeyWrapAlgorithm):
            with Undecryptable.catch():
                pt = aes_key_unwrap(k.raw(), c.ct)
        else:
            raise NotImplementedError(alg)
        return pt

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
        iv = tag = None
        if isinstance(alg, RSAKeyEncryptionAlgorithm):
            assert not aad
            ct = k.impl.encrypt(cek, *alg)
            result = EncryptionResult(enc=alg, ct=ct, iv=iv, tag=tag, aad=aad)
        elif isinstance(alg, AESKeyEncryptionAlgorithm):
            result = self.encrypt(k, cek, alg=alg)
        elif isinstance(alg, AESKeyWrapAlgorithm):
            ct = aes_key_wrap(k.raw(), cek)
            result = EncryptionResult(enc=alg, ct=ct)
        else:
            raise NotImplementedError(alg)
        return result

    def cek(
        self,
        k: 'JSONWebKey',
        alg: JSONWebAlgorithm,
        enc: JSONWebAlgorithm | None
    ) -> 'JSONWebKey':
        # TODO: Remove this
        from ._generation import symmetric
        assert enc is None or isinstance(enc, ContentEncryptionAlgorithm)
        if isinstance(alg, KeyEncryptionAlgorithm):
            assert enc is not None
            cek = symmetric(enc.keysize(), use='enc', alg=enc.name)
        elif isinstance(alg, (KeyAgreementAlgorithm, KeyAgreementWithWrappingAlgorithm)):
            epk = k.generate()
            cek = self.derive(k, epk.as_public(), alg, enc=enc)
        elif isinstance(alg, DirectEncryption):
            cek = k
        else:
            raise NotImplementedError
        return cek

    def derive(
        self,
        k: 'JSONWebKey',
        epk: 'JSONWebKey',
        alg: KeyAgreementWithWrappingAlgorithm | KeyAgreementAlgorithm,
        enc: JSONWebAlgorithm | None = None
    ):
        s = self.deriver.derive(
            epk.impl if k.is_public() else k.impl,
            p=k.impl if k.is_public() else epk.impl,
            alg=alg,
            enc=enc
        )
        return type(epk).model_validate({
            'k': Base64(bytes(s)),
            'alg': enc or alg.enc,
            'kty': 'oct',
            'use': 'enc'
        })