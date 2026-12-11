from aegisx.bases import EncryptionAlgorithm

from ._jsonwebalgorithm import JSONWebAlgorithm


class ContentEncryptionAlgorithm(EncryptionAlgorithm, JSONWebAlgorithm):
    __key_types__ = {'oct'}
    __private_key_ops__ = {'decrypt'}
    __public_key_ops__ = {'encrypt'}
    __usage__ = 'enc'