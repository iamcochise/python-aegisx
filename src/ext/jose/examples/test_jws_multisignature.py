

def test_jws_multi_example():
    # [start: setup-pki]
    from aegisx.ext import jwk
    from aegisx.ext import jose
    from aegisx.ext.jose import SignatureVerifier

    bob = jwk.dilithium('ML-DSA-65', kid='bob@acme.com')
    alice = jwk.dilithium('ML-DSA-65', kid='alice@acme.com')

    # There is also a third co-worker named Mallory, who recently
    # joined the budgeting team, but her key is not trusted by
    # Victor.
    mallory = jwk.dilithium('ML-DSA-65', kid='mallory@acme.com')

    # Victor has the public keys of both Bob and Alice.
    assert bob.alg is not None
    victor = SignatureVerifier(
        [bob.as_public(), alice.as_public()],
        algorithms={bob.alg}
    )
    # [end: setup-pki]

    # [start: bob-approves]
    # Bob creates a message in which he approves the invoice.
    message = b"""{
        "note": "I've checked our budget and this invoice is OK, Bob.",
        "invoice_id": "INV2027-0001",
        "invoice_amount": "$100000"
    }"""

    # Bob then signs off with his private key:
    jws = jose.jws(message)\
        .sign(bob)

    # Victor cannot verify the transaction yet, because he requires
    # two signatures. The example below will raise an exception:
    try:
        jose.verify(victor, jws.general(), min_signatures=2, algorithms={'ML-DSA-65'})
        assert False
    except jose.TokenException as e:
        print(e)
    # [end: bob-approves]

    # [start: mallory-impatient]
    # Mallory signs the JWS with her own key and submits it to Victor.
    jws.sign(mallory)

    # Since Mallory's public key is not trusted by Victor, attempting
    # to verify the JWS also raises an exception.
    try:
        jose.verify(victor, jws.general(), min_signatures=2, algorithms={'ML-DSA-65'})
        assert False
    except jose.TokenException as e:
        print(e)
    # [end: mallory-impatient]

    # [start: mallory-convinces]
    # Suppose Bob's signature is also duplicated (for example replayed by
    # Mallory or signed twice by Bob) so that the JWS has two signatures
    # from trusted keys.
    jws.sign(bob)

    # With Mallory's signature and Bob's first signature, there
    # should now be three.
    assert len(jws.signatures) == 3

    # Victor still does not accept the JWS, since both valid signatures
    # were created with the same key. The replay attempt fails.
    try:
        jose.verify(victor, jws.general(), min_signatures=2, algorithms={'ML-DSA-65'})
        assert False
    except jose.TokenException as e:
        print(e)
    # [end: mallory-convinces]

    # [start: alice-returns]
    # Remove the unusable signatures (both Mallory's untrusted signature and
    # Bob's duplicate). By default, validation rules are strict and any
    # untrusted or duplicate signer causes the complete JWS to be rejected,
    # even if other signatures satisfy the general validation rules.
    del jws.signatures[1:]

    # When Alice returns, she signs the JWS with her own private key
    # and finally Victor accepts it.
    jws.sign(alice)

    # Does not raise an exception.
    jose.verify(victor, jws.general(), min_signatures=2, algorithms={'ML-DSA-65'})
    # [end: alice-returns]