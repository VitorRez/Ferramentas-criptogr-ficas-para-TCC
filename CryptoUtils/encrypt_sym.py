from Crypto.Cipher import AES

def encrypt_sym(aes_key, msg):
    cipher = AES.new(aes_key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(msg)

    return cipher.nonce, ciphertext

def decrypt_sym(aes_key, nonce, ciphertext):
    cipher = AES.new(aes_key, AES.MODE_EAX, nonce)

    return cipher.decrypt(ciphertext)