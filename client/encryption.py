
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_key():
    """
    Generate a cryptographically secure 256-bit AES key.
    """
    return AESGCM.generate_key(bit_length=256)


def encrypt_data(data, key):
    """
    Encrypt data using AES-256-GCM.

    Returns:
        nonce: Unique 12-byte nonce.
        ciphertext: Encrypted data with authentication tag.
    """

    nonce = os.urandom(12)

    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        data,
        None
    )

    return nonce, ciphertext


def decrypt_data(nonce, ciphertext, key):
    """
    Decrypt AES-256-GCM encrypted data.

    Raises InvalidTag if the key, nonce,
    or ciphertext authentication fails.
    """

    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext
