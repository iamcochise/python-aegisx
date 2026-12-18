from cryptography.hazmat.primitives import hpke


class MLKEM768X25519Key:
    LEN_PUB = 1216
    kem = hpke.KEM.MLKEM768_X25519