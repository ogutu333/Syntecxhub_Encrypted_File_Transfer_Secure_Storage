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

def test_malformed_key_file_is_rejected(tmp_path):
    key_file = tmp_path / "master_key.json"
    key_file.write_text("{invalid json")

    with pytest.raises(ValueError):
        unlock_master_key("StrongTestPassword123!", key_file)

def test_non_dictionary_key_file_is_rejected(tmp_path):
    key_file = tmp_path / "master_key.json"
    key_file.write_text(json.dumps(["invalid", "structure"]))

    with pytest.raises(ValueError):
        unlock_master_key("StrongTestPassword123!", key_file)

def test_invalid_hex_data_is_rejected(tmp_path):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    protect_master_key(key, "StrongTestPassword123!", key_file)

    key_data = json.loads(key_file.read_text())
    key_data["salt"] = "not-valid-hex"
    key_file.write_text(json.dumps(key_data))

    with pytest.raises(ValueError):
        unlock_master_key("StrongTestPassword123!", key_file)

def test_invalid_master_key_type_is_rejected(tmp_path):
    key_file = tmp_path / "master_key.json"

    with pytest.raises(ValueError):
        protect_master_key(None, "StrongTestPassword123!", key_file)

def test_oversized_key_file_is_rejected(tmp_path):
    key_file = tmp_path / "master_key.json"
    key_file.write_bytes(b"A" * (16 * 1024 + 1))

    with pytest.raises(ValueError, match="Key file exceeds maximum size"):
        unlock_master_key("StrongTestPassword123!", key_file)

@pytest.mark.parametrize(
    "field",
    [
        "salt",
        "nonce",
        "encrypted_master_key",
        "argon2_parameters",
    ],
)
def test_missing_key_file_fields_are_rejected(tmp_path, field):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    protect_master_key(key, "StrongTestPassword123!", key_file)

    key_data = json.loads(key_file.read_text())
    del key_data[field]
    key_file.write_text(json.dumps(key_data))

    with pytest.raises(ValueError):
        unlock_master_key("StrongTestPassword123!", key_file)

@pytest.mark.parametrize(
    "field,value",
    [
        ("salt", ["invalid"]),
        ("nonce", 12345),
        ("encrypted_master_key", None),
        ("argon2_parameters", "invalid"),
    ],
)
def test_invalid_key_file_field_types_are_rejected(
    tmp_path, field, value
):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"

    protect_master_key(key, "StrongTestPassword123!", key_file)

    key_data = json.loads(key_file.read_text())
    key_data[field] = value
    key_file.write_text(json.dumps(key_data))

    with pytest.raises(ValueError):
        unlock_master_key("StrongTestPassword123!", key_file)

def test_key_file_symlink_is_rejected(tmp_path):
    key = generate_master_key()
    key_file = tmp_path / "master_key.json"
    external_key_file = tmp_path / "external_key.json"

    protect_master_key(
        key,
        "StrongTestPassword123!",
        key_file,
    )

    external_key_file.write_bytes(key_file.read_bytes())

    key_file.unlink()
    key_file.symlink_to(external_key_file)

    with pytest.raises(OSError):
        unlock_master_key("StrongTestPassword123!", key_file)

def test_non_regular_key_file_is_rejected(tmp_path):
    key_file = tmp_path / "master_key.json"

    key_file.mkdir()

    with pytest.raises(ValueError, match="regular key file"):
        unlock_master_key("StrongTestPassword123!", key_file)
