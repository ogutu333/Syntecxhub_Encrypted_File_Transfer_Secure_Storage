from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_keys(master_key, salt):
    """
    Derive separate encryption and authentication keys
    from a per-file master key using HKDF-SHA256.
    """

    if len(master_key) != 32:
        raise ValueError("Master key must be 32 bytes.")

    if len(salt) != 16:
        raise ValueError("Salt must be 16 bytes.")

    encryption_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"encrypted-file-transfer-encryption",
    ).derive(master_key)

    authentication_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"encrypted-file-transfer-authentication",
    ).derive(master_key)

    return encryption_key, authentication_key
