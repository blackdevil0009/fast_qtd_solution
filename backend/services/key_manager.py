# key_manager.py
import os
import base64
import json
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from datetime import datetime, timedelta


class KeyManager:
    """Handles AES/RSA key generation, rotation, and storage"""

    def __init__(self, rotation_interval_hours=24):
        self.rotation_interval = timedelta(hours=rotation_interval_hours)
        self.keys = {
            "aes": None,
            "rsa_private": None,
            "rsa_public": None,
            "last_rotated": None
        }
        self.rotate_keys()

    def rotate_keys(self):
        """Generate new AES + RSA keys"""
        # AES 256 key
        aes_key = os.urandom(32)

        # RSA keypair (2048-bit)
        rsa_private = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        rsa_public = rsa_private.public_key()

        self.keys.update({
            "aes": aes_key,
            "rsa_private": rsa_private,
            "rsa_public": rsa_public,
            "last_rotated": datetime.utcnow()
        })
        print("[KeyManager] 🔑 Keys rotated at", self.keys["last_rotated"])

    def check_rotation(self):
        """Auto-rotate if interval passed"""
        if datetime.utcnow() - self.keys["last_rotated"] > self.rotation_interval:
            self.rotate_keys()

    def encrypt_with_aes(self, plaintext: str) -> str:
        """Encrypt using AES"""
        self.check_rotation()
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(self.keys["aes"]), modes.CFB(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
        return base64.b64encode(iv + ciphertext).decode()

    def decrypt_with_aes(self, ciphertext_b64: str) -> str:
        """Decrypt AES"""
        data = base64.b64decode(ciphertext_b64)
        iv, ciphertext = data[:16], data[16:]
        cipher = Cipher(algorithms.AES(self.keys["aes"]), modes.CFB(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        return (decryptor.update(ciphertext) + decryptor.finalize()).decode()

    def encrypt_with_rsa(self, plaintext: str) -> str:
        """Encrypt using RSA public key"""
        self.check_rotation()
        ciphertext = self.keys["rsa_public"].encrypt(
            plaintext.encode(),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        return base64.b64encode(ciphertext).decode()

    def decrypt_with_rsa(self, ciphertext_b64: str) -> str:
        """Decrypt using RSA private key"""
        ciphertext = base64.b64decode(ciphertext_b64)
        plaintext = self.keys["rsa_private"].decrypt(
            ciphertext,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        return plaintext.decode()
