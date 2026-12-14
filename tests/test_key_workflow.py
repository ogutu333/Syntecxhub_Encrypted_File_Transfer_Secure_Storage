
import json
import pytest

from cryptography.exceptions import InvalidTag
from unittest.mock import patch

from client.key_workflow import (
    encrypt_file_with_password,
    decrypt_file_with_password,
)


def test_password_protected_file_encryption_and_recovery(tmp_path):
    original_file = tmp_path / "original.txt"
    encrypted_dir = tmp_path / "encrypted"
    key_file = tmp_path / "master_key.json"
    recovered_file = tmp_path / "recovered.txt"

    original_content = (
        b"Confidential security evidence for my file transfer project."
    )
    original_file.write_bytes(original_content)

    encrypt_file_with_password(
        original_file,
        encrypted_dir,
        key_file,
        "StrongTestPassword123!",
    )

    assert key_file.exists()
    assert encrypted_dir.exists()
    assert (encrypted_dir / "manifest.json").exists()

    key_data = json.loads(key_file.read_text())

    assert "encrypted_master_key" in key_data
    assert "master_key" not in key_data
    assert "password" not in key_data

    result = decrypt_file_with_password(
        encrypted_dir,
        recovered_file,
        key_file,
        "StrongTestPassword123!",
    )

    assert result["status"] == "success"
    assert recovered_file.read_bytes() == original_content


def test_wrong_password_prevents_file_recovery(tmp_path):
    original_file = tmp_path / "original.txt"
    encrypted_dir = tmp_path / "encrypted"
    key_file = tmp_path / "master_key.json"
    recovered_file = tmp_path / "recovered.txt"

    original_file.write_bytes(b"Sensitive information.")

    encrypt_file_with_password(
        original_file,
        encrypted_dir,
        key_file,
        "CorrectPassword123!",
    )

    with pytest.raises(InvalidTag):
        decrypt_file_with_password(
            encrypted_dir,
            recovered_file,
            key_file,
            "WrongPassword123!",
        )

    assert not recovered_file.exists()


def test_encryption_failure_removes_partial_output_and_key(tmp_path):
    original_file = tmp_path / "original.txt"
    encrypted_dir = tmp_path / "encrypted"
    key_file = tmp_path / "master_key.json"

    original_file.write_bytes(b"Confidential test data.")

    def simulate_encryption_failure(file_path, output_dir, key):
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "partial_chunk.bin").write_bytes(b"partial data")
        raise RuntimeError("Simulated encryption failure")

    with patch(
        "client.key_workflow.encrypt_file",
        side_effect=simulate_encryption_failure,
    ):
        with pytest.raises(
            RuntimeError,
            match="Simulated encryption failure",
        ):
            encrypt_file_with_password(
                original_file,
                encrypted_dir,
                key_file,
                "StrongTestPassword123!",
            )

    assert not encrypted_dir.exists()
    assert not key_file.exists()


def test_existing_output_directory_is_preserved(tmp_path):
    original_file = tmp_path / "original.txt"
    encrypted_dir = tmp_path / "encrypted"
    key_file = tmp_path / "master_key.json"

    original_file.write_bytes(b"Confidential test data.")

    encrypted_dir.mkdir()
    existing_file = encrypted_dir / "important.txt"
    existing_file.write_text("Do not delete this file.")

    with pytest.raises(FileExistsError):
        encrypt_file_with_password(
            original_file,
            encrypted_dir,
            key_file,
            "StrongTestPassword123!",
        )

    assert existing_file.exists()
    assert existing_file.read_text() == "Do not delete this file."
    assert not key_file.exists()

def test_empty_existing_output_directory_is_preserved(tmp_path):
    original_file = tmp_path / "original.txt"
    encrypted_dir = tmp_path / "encrypted"
    key_file = tmp_path / "master_key.json"

    original_file.write_bytes(b"Confidential test data.")
    encrypted_dir.mkdir()

    def simulate_encryption_failure(file_path, output_dir, key):
        (output_dir / "partial_chunk.bin").write_bytes(b"partial data")
        raise RuntimeError("Simulated encryption failure")

    with patch(
        "client.key_workflow.encrypt_file",
        side_effect=simulate_encryption_failure,
    ):
        with pytest.raises(RuntimeError):
            encrypt_file_with_password(
                original_file,
                encrypted_dir,
                key_file,
                "StrongTestPassword123!",
            )

    assert encrypted_dir.exists()
    assert list(encrypted_dir.iterdir()) == []
    assert not key_file.exists()
