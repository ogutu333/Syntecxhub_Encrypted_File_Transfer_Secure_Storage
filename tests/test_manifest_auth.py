import copy

from client.encryption import generate_key
from crypto.key_derivation import derive_keys
from crypto.manifest_auth import (
    create_manifest_hmac,
    verify_manifest_hmac
)


def create_test_keys():
    master_key = generate_key()
    salt = b"1234567890abcdef"

    _, authentication_key = derive_keys(
        master_key,
        salt
    )

    return authentication_key


def test_valid_manifest_signature():

    authentication_key = create_test_keys()

    manifest = {
        "algorithm": "AES-256-GCM",
        "total_chunks": 2,
        "original_size": 2048
    }

    manifest["hmac"] = create_manifest_hmac(
        manifest,
        authentication_key
    )

    assert verify_manifest_hmac(
        manifest,
        authentication_key
    )


def test_modified_manifest_is_rejected():

    authentication_key = create_test_keys()

    manifest = {
        "algorithm": "AES-256-GCM",
        "total_chunks": 2,
        "original_size": 2048
    }

    manifest["hmac"] = create_manifest_hmac(
        manifest,
        authentication_key
    )

    modified_manifest = copy.deepcopy(manifest)

    modified_manifest["total_chunks"] = 10

    assert not verify_manifest_hmac(
        modified_manifest,
        authentication_key
    )


def test_wrong_authentication_key_is_rejected():

    authentication_key = create_test_keys()
    wrong_key = create_test_keys()

    manifest = {
        "algorithm": "AES-256-GCM",
        "total_chunks": 1,
        "original_size": 1024
    }

    manifest["hmac"] = create_manifest_hmac(
        manifest,
        authentication_key
    )

    assert not verify_manifest_hmac(
        manifest,
        wrong_key
    )


def test_missing_signature_is_rejected():

    authentication_key = create_test_keys()

    manifest = {
        "algorithm": "AES-256-GCM",
        "total_chunks": 1
    }

    assert not verify_manifest_hmac(
        manifest,
        authentication_key
    )


def test_modified_signature_is_rejected():

    authentication_key = create_test_keys()

    manifest = {
        "algorithm": "AES-256-GCM",
        "total_chunks": 1
    }

    manifest["hmac"] = create_manifest_hmac(
        manifest,
        authentication_key
    )

    manifest["hmac"] = "invalidsignature"

    assert not verify_manifest_hmac(
        manifest,
        authentication_key
    )
