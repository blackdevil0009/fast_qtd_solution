# upi_crypto_service.py
import os
import time
import json
import base64
import logging
from typing import Dict, Any
from dataclasses import dataclass
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from cryptography.hazmat.primitives import hashes, serialization, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.exceptions import InvalidSignature

# ----------------------
# Config & Logging
# ----------------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("upi_crypto_service")

KEY_DIR = "keys"
RSA_PRIVATE_PATH = os.path.join(KEY_DIR, "server_rsa_private.pem")
RSA_PUBLIC_PATH = os.path.join(KEY_DIR, "server_rsa_public.pem")

# Session TTL seconds (avoid replay)
SESSION_TTL = 60  # 1 minute for demonstration; tune for production

app = FastAPI(title="UPI Crypto Service (AES+RSA)")

# ----------------------
# Utility dataclasses
# ----------------------
class InitiatePaymentRequest(BaseModel):
    payer_vpa: str
    payee_vpa: str
    amount: float
    currency: str
    timestamp: int  # epoch seconds from client for replay check (client should set current time)
    metadata: Dict[str, Any] = {}

class InitiatePaymentResponse(BaseModel):
    wrapped_key: str  # base64 of RSA-OAEP(wrap of AES session key)
    aes_nonce: str    # base64 nonce used by AES-GCM
    ciphertext: str   # base64 ciphertext of payload under AES-GCM
    signature: str    # base64 signature of ciphertext+nonce+timestamp
    server_timestamp: int

class ConfirmPaymentRequest(BaseModel):
    wrapped_key: str
    aes_nonce: str
    ciphertext: str
    signature: str
    client_timestamp: int

# ----------------------
# Key management
# ----------------------
def ensure_key_dir():
    os.makedirs(KEY_DIR, exist_ok=True)

def generate_rsa_keypair(key_size: int = 3072):
    """Generate RSA private/public key and write to files (PEM)."""
    ensure_key_dir()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(RSA_PRIVATE_PATH, "wb") as f:
        f.write(priv_pem)
    with open(RSA_PUBLIC_PATH, "wb") as f:
        f.write(pub_pem)
    logger.info("Generated RSA keypair and saved to %s and %s", RSA_PRIVATE_PATH, RSA_PUBLIC_PATH)
    return private_key

def load_rsa_private():
    if not os.path.exists(RSA_PRIVATE_PATH):
        return generate_rsa_keypair()
    with open(RSA_PRIVATE_PATH, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def load_rsa_public():
    if not os.path.exists(RSA_PUBLIC_PATH):
        generate_rsa_keypair()
    with open(RSA_PUBLIC_PATH, "rb") as f:
        return serialization.load_pem_public_key(f.read())

# ----------------------
# Cryptographic helpers
# ----------------------
def hkdf_derive(key_material: bytes, info: bytes = b"upi-session", length: int = 32) -> bytes:
    """HKDF derive key (SHA-256)."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(key_material)

def rsa_wrap_key(public_key, key_bytes: bytes) -> bytes:
    """Wrap (encrypt) symmetric key with RSA-OAEP."""
    wrapped = public_key.encrypt(
        key_bytes,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return wrapped

def rsa_unwrap_key(private_key, wrapped_key: bytes) -> bytes:
    """Unwrap (decrypt) symmetric key with RSA-OAEP."""
    unwrapped = private_key.decrypt(
        wrapped_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return unwrapped

def rsa_sign(private_key, message: bytes) -> bytes:
    """Sign message using RSA-PSS + SHA256."""
    signature = private_key.sign(
        message,
        asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=asym_padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    return signature

def rsa_verify(public_key, signature: bytes, message: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            message,
            asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=asym_padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False

def aes_gcm_encrypt(aes_key: bytes, plaintext: bytes, associated_data: bytes = b"") -> (bytes, bytes):
    """Return (nonce, ciphertext) using AES-GCM"""
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)  # 96-bit nonce
    ct = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ct

def aes_gcm_decrypt(aes_key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
    aesgcm = AESGCM(aes_key)
    pt = aesgcm.decrypt(nonce, ciphertext, associated_data)
    return pt

def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()

def ub64(s: str) -> bytes:
    return base64.b64decode(s.encode())

# ----------------------
# Service endpoints
# ----------------------
@app.post("/init_keys")
def init_keys():
    """Admin endpoint: initialize RSA keypair (if missing)."""
    private = generate_rsa_keypair()
    return {"status": "ok", "message": "RSA keypair generated"}

@app.post("/initiate_payment", response_model=InitiatePaymentResponse)
def initiate_payment(req: InitiatePaymentRequest):
    """
    Client initiates a payment. Server:
      - validates timestamp (simple replay protection)
      - creates AES session key (derived with HKDF for extra safety)
      - encrypts the payment payload with AES-GCM
      - wraps AES key with server RSA public key (RSA-OAEP)
      - signs the (ciphertext || nonce || timestamp) with server RSA-PSS
      - returns wrapped_key, aes_nonce, ciphertext, signature
    """
    # Basic timestamp check (client server time sync required)
    now = int(time.time())
    if abs(now - req.timestamp) > SESSION_TTL:
        # Allow small skew but not old requests
        raise HTTPException(status_code=400, detail="Timestamp outside allowed window (replay protection)")

    # Prepare payload
    payload = {
        "payer_vpa": req.payer_vpa,
        "payee_vpa": req.payee_vpa,
        "amount": req.amount,
        "currency": req.currency,
        "metadata": req.metadata,
        "issued_at": now
    }
    plaintext = json.dumps(payload, sort_keys=True).encode()

    # Generate ephemeral key material and derive AES key
    ephemeral = os.urandom(32)  # random material
    aes_key = hkdf_derive(ephemeral, info=b"upi-aes-session", length=32)  # AES-256 key

    # AES-GCM encrypt
    nonce, ciphertext = aes_gcm_encrypt(aes_key, plaintext, associated_data=str(req.timestamp).encode())

    # Wrap AES key with server RSA public key
    server_pub = load_rsa_public()
    wrapped_key = rsa_wrap_key(server_pub, ephemeral)  # we wrap ephemeral; server will HKDF-derive aes key

    # Compose signed data: ciphertext || nonce || timestamp (all base64)
    signed_blob = b"||".join([
        ciphertext,
        nonce,
        str(now).encode()
    ])

    # Sign using server private key
    server_priv = load_rsa_private()
    signature = rsa_sign(server_priv, signed_blob)

    response = {
        "wrapped_key": b64(wrapped_key),
        "aes_nonce": b64(nonce),
        "ciphertext": b64(ciphertext),
        "signature": b64(signature),
        "server_timestamp": now
    }

    return response

@app.post("/confirm_payment")
def confirm_payment(req: ConfirmPaymentRequest):
    """
    Server endpoint to confirm and decrypt a previously initiated payment.
    Client is expected to send back the wrapped key, nonce, ciphertext and signature (as-is).
    Server:
      - unwraps AES ephemeral material via RSA private key
      - derives AES key via HKDF
      - verifies signature over ciphertext||nonce||timestamp
      - decrypts AES-GCM ciphertext (using associated_data=client_timestamp)
      - performs business logic (here simulated)
    """
    # Basic timestamp check
    now = int(time.time())
    if abs(now - req.client_timestamp) > SESSION_TTL:
        raise HTTPException(status_code=400, detail="Timestamp outside allowed window (replay protection)")

    # base64 decode
    try:
        wrapped_key = ub64(req.wrapped_key)
        nonce = ub64(req.aes_nonce)
        ciphertext = ub64(req.ciphertext)
        signature = ub64(req.signature)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid base64 in fields: {e}")

    # Verify server signature first using server public key (defense-in-depth)
    server_pub = load_rsa_public()
    signed_blob = b"||".join([ciphertext, nonce, str(req.client_timestamp).encode()])
    if not rsa_verify(server_pub, signature, signed_blob):
        raise HTTPException(status_code=400, detail="Signature verification failed (server signature)")

    # Unwrap ephemeral with server private key
    server_priv = load_rsa_private()
    try:
        ephemeral = rsa_unwrap_key(server_priv, wrapped_key)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to unwrap AES key: {e}")

    # Derive AES key via HKDF again (same info = upi-aes-session)
    aes_key = hkdf_derive(ephemeral, info=b"upi-aes-session", length=32)

    # Decrypt
    try:
        plaintext = aes_gcm_decrypt(aes_key, nonce, ciphertext, associated_data=str(req.client_timestamp).encode())
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Decryption failed: {e}")

    # Parse JSON
    try:
        payload = json.loads(plaintext.decode())
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid payload JSON: {e}")

    # Business logic placeholder:
    # Here you'd check payer/payee, balance, AML/etc. For demo, just accept.
    result = {
        "status": "CONFIRMED",
        "payload": payload,
        "processed_at": now
    }
    return result

@app.post("/verify_signature")
def verify_signature(payload: Dict[str, Any]):
    """Utility: verify a signature provided in payload using server public key."""
    # payload must contain 'message' (base64) and 'signature' (base64)
    message_b64 = payload.get("message")
    signature_b64 = payload.get("signature")
    if not message_b64 or not signature_b64:
        raise HTTPException(status_code=400, detail="message and signature required (base64)")

    message = ub64(message_b64)
    signature = ub64(signature_b64)
    server_pub = load_rsa_public()
    ok = rsa_verify(server_pub, signature, message)
    return {"valid": ok}

# ----------------------
# Example client helpers (for testing locally)
# ----------------------
def example_client_flow():
    """
    Demonstrates how a client would call /initiate_payment and then /confirm_payment.
    In a real deployment:
      - client would not be able to unwrap the AES key (server keeps private key).
      - But client receives wrapped_key, nonce, ciphertext, signature and could forward them as-is
        when confirming or to a settlement endpoint.
    This function simulates the "roundtrip" where we call server endpoints locally.
    """
    import requests
    srv = "http://127.0.0.1:8000"

    ts = int(time.time())
    req = {
        "payer_vpa": "alice@bank",
        "payee_vpa": "bob@bank",
        "amount": 1234.5,
        "currency": "INR",
        "timestamp": ts,
        "metadata": {"note": "test payment"}
    }
    r1 = requests.post(f"{srv}/initiate_payment", json=req)
    if r1.status_code != 200:
        print("initiate_payment failed", r1.text)
        return
    data = r1.json()
    print("Initiate response:", data)

    # Simulate client sending back to /confirm_payment
    confirm_req = {
        "wrapped_key": data["wrapped_key"],
        "aes_nonce": data["aes_nonce"],
        "ciphertext": data["ciphertext"],
        "signature": data["signature"],
        "client_timestamp": data["server_timestamp"]  # roundtrip uses same ts
    }
    r2 = requests.post(f"{srv}/confirm_payment", json=confirm_req)
    print("Confirm response:", r2.status_code, r2.text)

# ----------------------
# Startup: ensure keys exist (so service is ready)
# ----------------------
@app.on_event("startup")
def startup_event():
    ensure_key_dir()
    if not os.path.exists(RSA_PRIVATE_PATH) or not os.path.exists(RSA_PUBLIC_PATH):
        generate_rsa_keypair()
    logger.info("UPI Crypto Service started and RSA keys ready.")
