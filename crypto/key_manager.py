
import json
import os
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Argon2id configuration
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # 64 MiB
ARGON2_PARALLELISM = 4
ARGON2_HASH_LENGTH = 32

# AES-GCM configuration
KEY_SIZE = 32
NONCE_SIZE = 12
SALT_SIZE = 16


def generate_master_key():
    """Generate a cryptographically secure 256-bit master key."""
    return AESGCM.generate_key(bit_length=256)


def derive_key_encryption_key(password, salt):
    """Derive a 256-bit key-encryption key using Argon2id."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must not be empty.")

    if len(salt) != SALT_SIZE:
        raise ValueError("Salt must be 16 bytes.")

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LENGTH,
        type=Type.ID,
    )


def protect_master_key(master_key, password, key_file):
    """Encrypt and save the master key using a password-derived key."""
    if len(master_key) != KEY_SIZE:
        raise ValueError("Master key must be 32 bytes.")

    key_file = Path(key_file)

    if key_file.exists():
        raise FileExistsError("Key file already exists.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    kek = derive_key_encryption_key(password, salt)
    encrypted_master_key = AESGCM(kek).encrypt(
        nonce,
        master_key,
        None,
    )

    key_data = {
        "algorithm": "AES-256-GCM",
        "key_derivation": "Argon2id",
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "encrypted_master_key": encrypted_master_key.hex(),
        "argon2_parameters": {
            "time_cost": ARGON2_TIME_COST,
            "memory_cost": ARGON2_MEMORY_COST,
            "parallelism": ARGON2_PARALLELISM,
            "hash_length": ARGON2_HASH_LENGTH,
        },
    }

    key_file.parent.mkdir(parents=True, exist_ok=True)

    with key_file.open("x", encoding="utf-8") as file:
        json.dump(key_data, file, indent=4)

    try:
        os.chmod(key_file, 0o600)
    except OSError:
        key_file.unlink(missing_ok=True)
        raise


def unlock_master_key(password, key_file):
    """Recover the master key using the correct password."""
    key_file = Path(key_file)

    with key_file.open("r", encoding="utf-8") as file:
        key_data = json.load(file)

    if key_data.get("algorithm") != "AES-256-GCM":
        raise ValueError("Unsupported encryption algorithm.")

    if key_data.get("key_derivation") != "Argon2id":
        raise ValueError("Unsupported key derivation method.")

    salt = bytes.fromhex(key_data["salt"])
    nonce = bytes.fromhex(key_data["nonce"])
    encrypted_master_key = bytes.fromhex(
        key_data["encrypted_master_key"]
    )

    if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
        raise ValueError("Invalid key file parameters.")

    parameters = key_data["argon2_parameters"]

    if parameters != {
        "time_cost": ARGON2_TIME_COST,
        "memory_cost": ARGON2_MEMORY_COST,
        "parallelism": ARGON2_PARALLELISM,
        "hash_length": ARGON2_HASH_LENGTH,
    }:
        raise ValueError("Unsupported Argon2id parameters.")

    kek = derive_key_encryption_key(password, salt)

    master_key = AESGCM(kek).decrypt(
        nonce,
        encrypted_master_key,
        None,
    )

    if len(master_key) != KEY_SIZE:
        raise ValueError("Recovered master key has an invalid length.")

    return master_key
