from cryptography.hazmat.primitives import hpke


class MLKEM1024P384Key:
    LEN_PUB = 1665
    kem = hpke.KEM.MLKEM1024_P384