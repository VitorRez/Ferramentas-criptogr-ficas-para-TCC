from argon2.low_level import hash_secret_raw, Type
from Crypto.Random import get_random_bytes
from .encrypt_sym import *
from .hash import *
import base64
import pickle

# Password-Based Key Derivation Function using Argon2
def argon2_kdf(password, salt=None):
    if salt is None:
        salt = get_random_bytes(16)

    key = hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=3,      
        memory_cost=2**16, 
        parallelism=1,    
        hash_len=16,      
        type=Type.ID     
    )

    return key, salt