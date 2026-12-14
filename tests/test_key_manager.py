
import json
import pytest

from cryptography.exceptions import InvalidTag

from crypto.key_manager import (
    generate_master_key,
    protect_master_key,
    unlock_master_key,
)


def test_master_key_is_32_bytes():
    key = generate_master_key()

    assert len(key) == 32


def test_master_key_can_be_protected_and_recovered(tmp_path):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    protect_master_key(key, "StrongTestPassword123!", key_file)

    recovered_key = unlock_master_key(
        "StrongTestPassword123!",
        key_file,
    )

    assert recovered_key == key


def test_wrong_password_is_rejected(tmp_path):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    protect_master_key(key, "CorrectPassword123!", key_file)

    with pytest.raises(InvalidTag):
        unlock_master_key("WrongPassword123!", key_file)


def test_modified_encrypted_key_is_rejected(tmp_path):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    protect_master_key(key, "StrongTestPassword123!", key_file)

    key_data = json.loads(key_file.read_text())

    encrypted_key = bytearray.fromhex(
        key_data["encrypted_master_key"]
    )
    encrypted_key[0] ^= 1

    key_data["encrypted_master_key"] = encrypted_key.hex()
    key_file.write_text(json.dumps(key_data))

    with pytest.raises(InvalidTag):
        unlock_master_key("StrongTestPassword123!", key_file)


def test_existing_key_file_cannot_be_overwritten(tmp_path):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    protect_master_key(key, "StrongTestPassword123!", key_file)

    with pytest.raises(FileExistsError):
        protect_master_key(key, "AnotherPassword123!", key_file)


def test_empty_password_is_rejected(tmp_path):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    with pytest.raises(ValueError, match="Password must not be empty"):
        protect_master_key(key, "", key_file)


def test_key_file_permissions_are_restricted(tmp_path):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    protect_master_key(key, "StrongTestPassword123!", key_file)

    assert key_file.stat().st_mode & 0o777 == 0o600
