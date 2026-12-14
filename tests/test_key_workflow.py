
import json
import pytest

from cryptography.exceptions import InvalidTag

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
