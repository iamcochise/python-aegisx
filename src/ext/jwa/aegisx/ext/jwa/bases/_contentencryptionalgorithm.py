from aegisx.bases import EncryptionAlgorithm

from ._jsonwebalgorithm import JSONWebAlgorithm


class ContentEncryptionAlgorithm(EncryptionAlgorithm, JSONWebAlgorithm):
    __key_types__ = {'oct'}
    __key_ops__ = {'encrypt', 'decrypt'}
    __usage__ = 'enc'