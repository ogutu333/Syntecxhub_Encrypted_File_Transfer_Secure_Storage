
import json

from client.encryption import generate_key
from client.transfer import encrypt_file, decrypt_file


def prepare_encrypted_file(tmp_path):
    """Create a small encrypted file for authentication tests."""

    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential security evidence.")

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"

    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    return encrypted_dir, reconstructed, key


def modify_manifest(encrypted_dir, modification):
    """Load, modify and save the manifest."""

    manifest_path = encrypted_dir / "manifest.json"

    with open(manifest_path, "r") as file:
        manifest = json.load(file)

    modification(manifest)

    with open(manifest_path, "w") as file:
        json.dump(manifest, file, indent=4)


def test_modified_chunk_count_rejected(tmp_path):

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    modify_manifest(
        encrypted_dir,
        lambda manifest: manifest.update({
            "total_chunks": manifest["total_chunks"] + 1
        })
    )

    import pytest

    with pytest.raises(
        ValueError,
        match="Manifest authentication failed"
    ):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()


def test_modified_salt_rejected(tmp_path):

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    def change_salt(manifest):
        salt = bytearray.fromhex(manifest["salt"])
        salt[0] ^= 1
        manifest["salt"] = salt.hex()

    modify_manifest(encrypted_dir, change_salt)

    import pytest

    with pytest.raises(
        ValueError,
        match="Manifest authentication failed"
    ):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()


def test_missing_manifest_hmac_rejected(tmp_path):

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    modify_manifest(
        encrypted_dir,
        lambda manifest: manifest.pop("hmac")
    )

    import pytest

    with pytest.raises(
        ValueError,
        match="Manifest authentication failed"
    ):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()


def test_modified_original_hash_rejected(tmp_path):

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    modify_manifest(
        encrypted_dir,
        lambda manifest: manifest.update({
            "original_sha256": "0" * 64
        })
    )

    import pytest

    with pytest.raises(
        ValueError,
        match="Manifest authentication failed"
    ):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()


def test_modified_chunk_filename_rejected(tmp_path):

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    modify_manifest(
        encrypted_dir,
        lambda manifest: manifest["chunks"][0].update({
            "filename": "modified_chunk.bin"
        })
    )

    import pytest

    with pytest.raises(
        ValueError,
        match="Manifest authentication failed"
    ):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()
