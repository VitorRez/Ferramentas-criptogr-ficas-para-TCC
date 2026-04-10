import base64
import re 

def export_key(key, type='public'):
    key_64 = base64.b64encode(key).decode('utf-8')

    if type == 'public':
        return f'-----BEGIN PUBLIC KEY-----\n{key_64}\n-----END PUBLIC KEY-----'
    else:
        return f'-----BEGIN PRIVATE KEY-----\n{key_64}\n-----END PRIVATE KEY-----'

def import_key(pem_data):
    lines = pem_data.strip().splitlines()

    lines = [line.strip() for line in lines if not line.startswith("-----")]

    pem_body = ''.join(lines)

    return base64.b64decode(pem_body)
