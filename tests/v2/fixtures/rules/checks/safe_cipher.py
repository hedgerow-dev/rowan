from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import modes


def gcm_mode(nonce: bytes):
    return modes.GCM(nonce)


def pycryptodome_gcm(key: bytes):
    return AES.new(key, AES.MODE_GCM)
