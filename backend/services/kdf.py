

import os 

from cryptography .hazmat .primitives import hashes 
from cryptography .hazmat .primitives .kdf .pbkdf2 import PBKDF2HMAC 

KDF_ALGORITHM ="pbkdf2-hmac-sha256"
SALT_BYTES =16 
KEY_BYTES =32 

MIN_ITERATIONS =1_000 
MAX_ITERATIONS =10_000_000 


def generate_salt ()->bytes :
    return os .urandom (SALT_BYTES )


def derive_key (secret :str ,salt :bytes ,iterations :int )->bytes :
    if not MIN_ITERATIONS <=iterations <=MAX_ITERATIONS :
        raise ValueError ("KDF iteration count out of range")
    if len (salt )<SALT_BYTES :
        raise ValueError ("KDF salt too short")
    kdf =PBKDF2HMAC (algorithm =hashes .SHA256 (),length =KEY_BYTES ,salt =salt ,iterations =iterations )
    return kdf .derive (secret .encode ("utf-8"))
