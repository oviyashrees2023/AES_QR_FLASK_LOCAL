import os, base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding

# AES-GCM helpers (data keys)
def generate_data_key():
    return AESGCM.generate_key(bit_length=256)  # bytes

def encrypt_bytes_with_data_key(data_key: bytes, plaintext: bytes) -> bytes:
    aesgcm = AESGCM(data_key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    # store nonce + ct
    return nonce + ct

def decrypt_bytes_with_data_key(data_key: bytes, packed: bytes) -> bytes:
    nonce = packed[:12]
    ct = packed[12:]
    aesgcm = AESGCM(data_key)
    return aesgcm.decrypt(nonce, ct, None)

# RSA helpers
def generate_rsa_keypair(password: str):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pub = priv.public_key()
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode())
    ).decode()
    return pub_pem, priv_pem

def encrypt_data_key_for_recipient(data_key: bytes, recipient_pub_pem: str) -> bytes:
    pub = serialization.load_pem_public_key(recipient_pub_pem.encode())
    enc = pub.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return enc

def decrypt_data_key_with_private(enc_key: bytes, recipient_priv_pem: str, password: str) -> bytes:
    priv = serialization.load_pem_private_key(recipient_priv_pem.encode(), password=password.encode())
    dk = priv.decrypt(
        enc_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return dk
