from Falcon.falcon import  *
from CryptoUtils.encrypt_sym import *
from CryptoUtils.argon2_kdf import *
from kyber_py.kyber import Kyber1024 as k
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from key_manager import *
import pickle

def generate(n=1024):
    sk_sign = SecretKey(n=n)
    pk_sign = PublicKey(sk=sk_sign)

    pk_enc, sk_enc = k.keygen()

    return {'sk_sign': sk_sign, 'pk_sign': pk_sign,
            'sk_enc': sk_enc,   'pk_enc': pk_enc  }

def encrypt(message, pk_enc):
    key, c = k.encaps(pk_enc)

    if not isinstance(message, bytes):
        message = message.encode('utf-8')

    nonce, ciphertext = encrypt_sym(key[:32], message)

    return pickle.dumps([ciphertext, nonce, c])

def decrypt(ciphertext, sk_enc):
    cipher = pickle.loads(ciphertext)
    
    ciphertext, nonce, c = cipher

    _key = k.decaps(sk_enc, c)

    message = decrypt_sym(_key[:32], nonce, ciphertext)

    return message

def sign(message, sk_sign):
    if not isinstance(message, bytes):
        message = message.encode()

    return pickle.dumps(sk_sign.sign(message))

def verify(message, signature, pk_sign):
    signature = pickle.loads(signature)

    if not isinstance(message, bytes):
        message = message.encode()

    return pk_sign.verify(message, signature)


password = "password" 
message = "test"
keys = generate()

sk_sign = store_key(keys['sk_sign'], password)
pk_sign = store_key(keys['pk_sign'])
sk_enc = store_key(keys['sk_enc'], password)
pk_enc = store_key(keys['pk_enc'])

sk_sign = search_key(sk_sign, password)
pk_sign = search_key(pk_sign)
sk_enc = search_key(sk_enc, password)
pk_enc = search_key(pk_enc)

enc_message = encrypt(message, pk_enc)
dec_message = decrypt(enc_message, sk_enc)

signature = sign(message, sk_sign)
print(verify(message, signature, pk_sign))

print(dec_message)