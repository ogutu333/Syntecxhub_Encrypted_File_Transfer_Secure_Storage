import pytest

from client.encryption import generate_key
from crypto.key_derivation import derive_keys


def test_key_derivation_returns_two_keys():

    master_key = generate_key()
    salt = b"1234567890abcdef"

    encryption_key, authentication_key = derive_keys(
        master_key,
        salt
    )

    assert len(encryption_key) == 32
    assert len(authentication_key) == 32


def test_derived_keys_are_different():

    master_key = generate_key()
    salt = b"1234567890abcdef"

    encryption_key, authentication_key = derive_keys(
        master_key,
        salt
    )

    assert encryption_key != authentication_key


def test_same_inputs_produce_same_keys():

    master_key = generate_key()
    salt = b"1234567890abcdef"

    first_result = derive_keys(master_key, salt)
    second_result = derive_keys(master_key, salt)

    assert first_result == second_result


def test_different_salts_produce_different_keys():

    master_key = generate_key()

    salt_one = b"1234567890abcdef"
    salt_two = b"abcdef1234567890"

    first_result = derive_keys(master_key, salt_one)
    second_result = derive_keys(master_key, salt_two)

    assert first_result != second_result


def test_invalid_master_key_length_rejected():

    invalid_master_key = b"short"
    salt = b"1234567890abcdef"

    with pytest.raises(ValueError, match="Master key"):
        derive_keys(invalid_master_key, salt)


def test_invalid_salt_length_rejected():

    master_key = generate_key()
    invalid_salt = b"short"

    with pytest.raises(ValueError, match="Salt"):
        derive_keys(master_key, invalid_salt)
