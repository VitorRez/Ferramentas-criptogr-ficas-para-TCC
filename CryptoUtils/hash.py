from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
import base64
import pickle

def add_salt(text, salt):
    return text+salt

def create_hash(text):
    return SHA256.new(text).digest()

def verify_hash_with_text(text, hash):
    text_hash = SHA256.new(text).digest()

    return text_hash == hash

def verify_hash_with_hash(hash1, hash2):
    return hash1 == hash2
