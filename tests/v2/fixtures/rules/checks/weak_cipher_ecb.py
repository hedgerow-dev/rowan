from Crypto.Cipher import AES, ARC4, Blowfish, DES
from cryptography.hazmat.primitives.ciphers import modes


def ecb_mode():
    return modes.ECB()  # expect: check


def pycryptodome_ecb(key: bytes):
    return AES.new(key, AES.MODE_ECB)  # expect: check


def weak_ciphers(key: bytes):
    a = ARC4.new(key)  # expect: check
    b = DES.new(key, DES.MODE_CBC)  # expect: check
    c = Blowfish.new(key, Blowfish.MODE_CBC)  # expect: check
    return a, b, c
