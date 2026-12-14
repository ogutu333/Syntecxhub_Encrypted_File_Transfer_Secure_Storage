
import pytest

from cryptography.exceptions import InvalidTag

from client.encryption import (
    generate_key,
    encrypt_data,
    decrypt_data
)


def test_key_generation():
    key = generate_key()

    assert len(key) == 32


def test_encryption_changes_original_data():
    key = generate_key()

    original_data = b"This is a confidential document."

    nonce, ciphertext = encrypt_data(original_data, key)

    assert ciphertext != original_data
    assert nonce is not None


def test_successful_decryption():
    key = generate_key()

    original_data = b"Sensitive file contents."

    nonce, ciphertext = encrypt_data(original_data, key)

    decrypted_data = decrypt_data(
        nonce,
        ciphertext,
        key
    )

    assert decrypted_data == original_data


def test_wrong_key_rejected():
    key1 = generate_key()
    key2 = generate_key()

    original_data = b"Confidential information."

    nonce, ciphertext = encrypt_data(original_data, key1)

    with pytest.raises(InvalidTag):
        decrypt_data(nonce, ciphertext, key2)


def test_modified_ciphertext_rejected():
    key = generate_key()

    original_data = b"Important security evidence."

    nonce, ciphertext = encrypt_data(original_data, key)

    tampered_ciphertext = bytearray(ciphertext)

    tampered_ciphertext[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_data(
            nonce,
            bytes(tampered_ciphertext),
            key
        )
