import pathlib


AEGIS_USER_DIR: pathlib.Path = pathlib.Path("~/.aegisx").expanduser()

AEGIS_KEYDIR = AEGIS_USER_DIR.joinpath('keys')

AEGIS_CONFIG_FILE: pathlib.Path = AEGIS_USER_DIR.joinpath('settings.json')

AEGISX_LIBDIR: pathlib.Path = AEGIS_USER_DIR.joinpath('lib')

# OIDS
ID_EC_PUBLIC_KEY = '1.2.840.10045.2.1'
ID_RSA_PKCS_1_5  = '1.2.840.113549.1.1.1'
ID_RSA_OAEP      = '1.2.840.113549.1.1.7'
ID_X25519        = '1.3.101.110'
ID_X448          = '1.3.101.111'
ID_AES128_WRAP   = '2.16.840.1.101.3.4.1.5'
ID_AES128_GCM    = '2.16.840.1.101.3.4.1.6'
ID_AES192_WRAP   = '2.16.840.1.101.3.4.1.25'
ID_AES192_GCM    = '2.16.840.1.101.3.4.1.26'
ID_AES256_WRAP   = '2.16.840.1.101.3.4.1.45'
ID_AES256_GCM    = '2.16.840.1.101.3.4.1.46'
