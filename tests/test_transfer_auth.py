import json

from client.encryption import generate_key
from client.transfer import encrypt_file, decrypt_file
from crypto.key_derivation import derive_keys
from crypto.manifest_auth import create_manifest_hmac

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


import pytest


def create_authenticated_manifest(encrypted_dir, key, modification):
    """Modify a manifest and generate a valid HMAC for testing."""

    manifest_path = encrypted_dir / "manifest.json"

    with open(manifest_path, "r") as file:
        manifest = json.load(file)

    modification(manifest)

    salt = bytes.fromhex(manifest["salt"])

    _, authentication_key = derive_keys(key, salt)

    manifest["hmac"] = create_manifest_hmac(
        manifest,
        authentication_key
    )

    with open(manifest_path, "w") as file:
        json.dump(manifest, file, indent=4)


@pytest.mark.parametrize(
    "malicious_filename",
    [
        "../outside.bin",
        "/tmp/outside.bin",
        "unexpected_file.bin",
    ]
)
def test_invalid_chunk_filename_rejected(
    tmp_path,
    malicious_filename
):
    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    create_authenticated_manifest(
        encrypted_dir,
        key,
        lambda manifest: manifest["chunks"][0].update({
            "filename": malicious_filename
        })
    )

    with pytest.raises(
        ValueError,
        match="Invalid chunk filename"
    ):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()


@pytest.mark.parametrize(
    "modification",
    [
        lambda manifest: manifest.update({"chunks": None}),
        lambda manifest: manifest["chunks"][0].update({"index": "zero"}),
        lambda manifest: manifest["chunks"][0].update({"nonce": "invalid"}),
        lambda manifest: manifest["chunks"][0].update({"sha256": "invalid"}),
        lambda manifest: manifest["chunks"][0].update({"size": -1}),
        lambda manifest: manifest.update({"original_size": -1}),
        lambda manifest: manifest.update({"total_chunks": True}),
    ],
    ids=[
        "chunks-not-a-list",
        "invalid-chunk-index",
        "invalid-nonce",
        "invalid-chunk-hash",
        "negative-chunk-size",
        "negative-original-size",
        "boolean-chunk-count",
    ]
)
def test_malformed_authenticated_manifest_rejected(
    tmp_path,
    modification
):
    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    create_authenticated_manifest(
        encrypted_dir,
        key,
        modification
    )

    with pytest.raises(
        ValueError,
        match="Invalid manifest structure"
    ):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()

def test_non_final_chunk_must_be_full_size(tmp_path):
    # Create a file containing exactly two full chunks.
    original = tmp_path / "large_original.bin"
    original.write_bytes(b"A" * (2 * 1024 * 1024))

    encrypted_dir = tmp_path / "large_encrypted"
    reconstructed = tmp_path / "reconstructed.bin"
    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    def modification(manifest):
        manifest["chunks"][0]["size"] = 100

    create_authenticated_manifest(
        encrypted_dir,
        key,
        modification
    )

    with pytest.raises(
        ValueError,
        match="Invalid manifest structure"
    ):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()

def test_chunk_count_must_match_original_size(tmp_path):
    encrypted_dir, reconstructed, key = prepare_encrypted_file(tmp_path)

    def modification(manifest):
        manifest["total_chunks"] = 2

    create_authenticated_manifest(encrypted_dir, key, modification)

    with pytest.raises(ValueError, match="Invalid manifest structure"):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()

def test_oversized_manifest_rejected(tmp_path):
    encrypted_dir, reconstructed, key = prepare_encrypted_file(tmp_path)

    manifest_path = encrypted_dir / "manifest.json"

    # Create a manifest larger than the configured maximum.
    manifest_path.write_bytes(
        b" " * (10 * 1024 * 1024 + 1)
    )

    with pytest.raises(ValueError, match="Manifest exceeds maximum size"):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()


def test_original_file_size_limit_enforced(tmp_path):
    encrypted_dir, reconstructed, key = prepare_encrypted_file(tmp_path)

    def modification(manifest):
        manifest["original_size"] = 2 * 1024 * 1024 * 1024

    create_authenticated_manifest(encrypted_dir, key, modification)

    with pytest.raises(ValueError, match="Invalid manifest structure"):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()

def test_invalid_manifest_json_rejected(tmp_path):
    import pytest

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    manifest_path = encrypted_dir / "manifest.json"

    # Replace the valid manifest with malformed JSON.
    manifest_path.write_bytes(b'{"algorithm": invalid}')

    with pytest.raises(
        ValueError,
        match="Invalid manifest JSON"
    ):
        decrypt_file(
            encrypted_dir,
            reconstructed,
            key
        )

    assert not reconstructed.exists()

def test_manifest_symlink_is_rejected(tmp_path):
    import pytest

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    manifest_path = encrypted_dir / "manifest.json"
    external_manifest = tmp_path / "external_manifest.json"

    # Copy the valid manifest outside the encrypted directory.
    external_manifest.write_bytes(manifest_path.read_bytes())

    # Replace the original manifest with a symbolic link.
    manifest_path.unlink()
    manifest_path.symlink_to(external_manifest)

    with pytest.raises(OSError):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()

def test_chunk_symlink_is_rejected(tmp_path):
    import pytest

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    manifest_path = encrypted_dir / "manifest.json"

    with open(manifest_path, "r") as file:
        manifest = json.load(file)

    chunk_path = encrypted_dir / manifest["chunks"][0]["filename"]
    external_chunk = tmp_path / "external_chunk.bin"

    # Copy the original encrypted chunk outside the directory.
    external_chunk.write_bytes(chunk_path.read_bytes())

    # Replace the chunk with a symbolic link.
    chunk_path.unlink()
    chunk_path.symlink_to(external_chunk)

    with pytest.raises(OSError):
        decrypt_file(encrypted_dir, reconstructed, key)

    assert not reconstructed.exists()

def test_encryption_output_directory_symlink_is_rejected(tmp_path):

    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential information.")

    actual_directory = tmp_path / "actual_encrypted"
    actual_directory.mkdir()

    linked_directory = tmp_path / "linked_encrypted"
    linked_directory.symlink_to(
        actual_directory,
        target_is_directory=True
    )

    with pytest.raises(
        ValueError,
        match="must not be a symbolic link"
    ):
        encrypt_file(
            original,
            linked_directory,
            generate_key()
        )

    assert list(actual_directory.iterdir()) == []

def test_decryption_input_directory_symlink_is_rejected(tmp_path):

    encrypted_dir, reconstructed, key = prepare_encrypted_file(
        tmp_path
    )

    linked_directory = tmp_path / "linked_encrypted"
    linked_directory.symlink_to(
        encrypted_dir,
        target_is_directory=True
    )

    with pytest.raises(
        ValueError,
        match="must not be a symbolic link"
    ):
        decrypt_file(
            linked_directory,
            reconstructed,
            key
        )

    assert not reconstructed.exists()

def test_encryption_rejects_file_as_output_directory(tmp_path):

    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential information.")

    output_file = tmp_path / "not_a_directory"
    output_file.write_text("existing data")

    with pytest.raises(
        ValueError,
        match="Output directory must be a directory"
    ):
        encrypt_file(
            original,
            output_file,
            generate_key()
        )


def test_decryption_rejects_file_as_input_directory(tmp_path):

    input_file = tmp_path / "not_a_directory"
    input_file.write_text("not a directory")

    reconstructed = tmp_path / "reconstructed.txt"

    with pytest.raises(
        ValueError,
        match="Input directory must be a directory"
    ):
        decrypt_file(
            input_file,
            reconstructed,
            generate_key()
        )

    assert not reconstructed.exists()

def test_encryption_source_symlink_is_rejected(tmp_path):

    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential information.")

    linked_source = tmp_path / "linked_source.txt"
    linked_source.symlink_to(original)

    encrypted_dir = tmp_path / "encrypted"

    with pytest.raises(OSError):
        encrypt_file(
            linked_source,
            encrypted_dir,
            generate_key()
        )

    assert not encrypted_dir.exists()
