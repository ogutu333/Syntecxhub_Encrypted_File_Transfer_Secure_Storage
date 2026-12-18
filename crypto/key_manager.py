import json
import os
import stat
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

MAX_KEY_FILE_SIZE = 16 * 1024  # 16 KiB

def _open_regular_file(file_path):
    """
    Open a regular file without following symbolic links.
    """

    file_descriptor = os.open(
        file_path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    try:
        file_info = os.fstat(file_descriptor)

        if not stat.S_ISREG(file_info.st_mode):
            raise ValueError("Expected a regular key file.")

        return os.fdopen(file_descriptor, "rb")

    except Exception:
        os.close(file_descriptor)
        raise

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
    if not isinstance(master_key, bytes) or len(master_key) != KEY_SIZE:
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

    file_descriptor = None
    file_created = False

    try:
        file_descriptor = os.open(
            key_file,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        file_created = True

        with os.fdopen(
            file_descriptor,
            "w",
            encoding="utf-8",
        ) as file:
            file_descriptor = None
            json.dump(key_data, file, indent=4)

    except Exception:
        if file_descriptor is not None:
            os.close(file_descriptor)

        if file_created:
            key_file.unlink(missing_ok=True)

        raise


def unlock_master_key(password, key_file):
    """Recover the master key using the correct password."""
    key_file = Path(key_file)

    try:
        with _open_regular_file(key_file) as file:
            raw_data = file.read(MAX_KEY_FILE_SIZE + 1)

        if len(raw_data) > MAX_KEY_FILE_SIZE:
            raise ValueError("Key file exceeds maximum size.")

        key_data = json.loads(raw_data.decode("utf-8"))

    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError("Invalid key file format.") from error

    if not isinstance(key_data, dict):
        raise ValueError("Invalid key file structure.")

    required_fields = {
        "algorithm",
        "key_derivation",
        "salt",
        "nonce",
        "encrypted_master_key",
        "argon2_parameters",
    }

    if not required_fields.issubset(key_data):
        raise ValueError("Key file is missing required fields.")

    if key_data["algorithm"] != "AES-256-GCM":
        raise ValueError("Unsupported encryption algorithm.")

    if key_data["key_derivation"] != "Argon2id":
        raise ValueError("Unsupported key derivation method.")

    salt_hex = key_data["salt"]
    nonce_hex = key_data["nonce"]
    encrypted_key_hex = key_data["encrypted_master_key"]

    if not all(
        isinstance(value, str)
        for value in (salt_hex, nonce_hex, encrypted_key_hex)
    ):
        raise ValueError("Invalid key file field types.")

    try:
        salt = bytes.fromhex(salt_hex)
        nonce = bytes.fromhex(nonce_hex)
        encrypted_master_key = bytes.fromhex(encrypted_key_hex)
    except ValueError as error:
        raise ValueError("Invalid hexadecimal key data.") from error

    if (
        len(salt) != SALT_SIZE
        or len(nonce) != NONCE_SIZE
        or len(encrypted_master_key) != KEY_SIZE + 16
    ):
        raise ValueError("Invalid key file parameters.")

    parameters = key_data["argon2_parameters"]

    expected_parameters = {
        "time_cost": ARGON2_TIME_COST,
        "memory_cost": ARGON2_MEMORY_COST,
        "parallelism": ARGON2_PARALLELISM,
        "hash_length": ARGON2_HASH_LENGTH,
    }

    if not isinstance(parameters, dict) or parameters != expected_parameters:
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
