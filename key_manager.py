from CryptoUtils.hash import *
from CryptoUtils.keys import *
from CryptoUtils.argon2_kdf import *
import base64
import datetime

def store_key(key, password=None):
    key = pickle.dumps(key)

    if not password:
        return pickle.dumps(export_key(key))
    
    if not isinstance(password, bytes):
        password = password.encode('utf-8')
        
    key_argon2, salt = argon2_kdf(password)
    nonce, enc_key = encrypt_sym(key_argon2, key)

    return pickle.dumps([nonce, salt, export_key(enc_key, "private")])

def search_key(key, password=None):
    key = pickle.loads(key)

    if not password:
        key = import_key(key)
        return pickle.loads(key)
    
    nonce, salt, key = key
    
    if not isinstance(password, bytes):
        password = password.encode('utf-8')
    
    key = import_key(key)
    key_argon2, salt = argon2_kdf(password, salt)
    key = decrypt_sym(key_argon2, nonce, key)

    return pickle.loads(key)