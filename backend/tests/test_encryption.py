import pytest 

from services import encryption ,kdf 


def test_round_trip_json ():
    key =encryption .generate_key ()
    nonce ,ct =encryption .encrypt_json (key ,{"password":"hunter2"},b"aad")
    assert b"hunter2"not in ct 
    assert encryption .decrypt_json (key ,nonce ,ct ,b"aad")=={"password":"hunter2"}


def test_key_is_256_bits ():
    assert len (encryption .generate_key ())==32 


def test_wrong_key_fails ():
    nonce ,ct =encryption .encrypt (encryption .generate_key (),b"secret",b"aad")
    with pytest .raises (encryption .DecryptionError ):
        encryption .decrypt (encryption .generate_key (),nonce ,ct ,b"aad")


def test_tampered_ciphertext_fails ():
    key =encryption .generate_key ()
    nonce ,ct =encryption .encrypt (key ,b"secret",b"aad")
    tampered =bytes ([ct [0 ]^1 ])+ct [1 :]
    with pytest .raises (encryption .DecryptionError ):
        encryption .decrypt (key ,nonce ,tampered ,b"aad")


def test_wrong_associated_data_fails ():
    key =encryption .generate_key ()
    nonce ,ct =encryption .encrypt (key ,b"secret",b"row-1")
    with pytest .raises (encryption .DecryptionError ):
        encryption .decrypt (key ,nonce ,ct ,b"row-2")


def test_nonces_are_unique ():
    key =encryption .generate_key ()
    nonces ={encryption .encrypt (key ,b"x",b"")[0 ]for _ in range (500 )}
    assert len (nonces )==500 
    assert all (len (n )==encryption .NONCE_BYTES for n in nonces )


def test_same_plaintext_gives_different_ciphertexts ():
    key =encryption .generate_key ()
    assert encryption .encrypt (key ,b"same",b"")[1 ]!=encryption .encrypt (key ,b"same",b"")[1 ]


def test_kdf_is_deterministic_and_salted ():
    salt =kdf .generate_salt ()
    assert kdf .derive_key ("1234",salt ,2_000 )==kdf .derive_key ("1234",salt ,2_000 )
    assert kdf .derive_key ("1234",salt ,2_000 )!=kdf .derive_key ("1235",salt ,2_000 )
    assert kdf .derive_key ("1234",salt ,2_000 )!=kdf .derive_key ("1234",kdf .generate_salt (),2_000 )
    assert len (kdf .derive_key ("1234",salt ,2_000 ))==32 


def test_kdf_matches_reference_pbkdf2 ():
    import hashlib 

    salt =b"0123456789abcdef"
    assert kdf .derive_key ("482915",salt ,5_000 )==hashlib .pbkdf2_hmac ("sha256",b"482915",salt ,5_000 ,32 )


def test_kdf_rejects_bad_parameters ():
    with pytest .raises (ValueError ):
        kdf .derive_key ("1234",b"short",2_000 )
    with pytest .raises (ValueError ):
        kdf .derive_key ("1234",kdf .generate_salt (),10 )
