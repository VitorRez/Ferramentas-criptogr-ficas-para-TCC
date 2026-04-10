from falcon import *

message = b'banana'

sk = SecretKey(n=1024)
pk = PublicKey(sk=sk)

#print(sk)
#print(pk)

signature = sk.sign(message=message)

#print(signature)
print(pk.verify(message=message, signature=signature))