from aegisx.ext import jose


def test_inspect_compact_jws_from_str(token_str: str):
    jws = jose.inspect(token_str)
    assert isinstance(jws, jose.MultiSignature)


def test_inspect_compact_jws_from_bytes(token_bytes: bytes):
    jws = jose.inspect(token_bytes)
    assert isinstance(jws, jose.MultiSignature)