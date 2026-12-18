import json
import hashlib

import pytest

from fastapi.testclient import TestClient

from client.transfer import encrypt_file
from server.main import app


client = TestClient(app)


@pytest.fixture
def encrypted_upload(tmp_path, monkeypatch):
    from server import main

    monkeypatch.setattr(
        main,
        "UPLOAD_STORAGE_DIR",
        tmp_path / "uploads"
    )

    source_file = tmp_path / "confidential.txt"
    source_file.write_bytes(
        b"Confidential test information for upload."
    )

    encrypted_dir = tmp_path / "encrypted"
    key = b"T" * 32

    manifest = encrypt_file(
        source_file,
        encrypted_dir,
        key
    )

    chunks = []

    for chunk_info in manifest["chunks"]:
        chunk_path = encrypted_dir / chunk_info["filename"]

        chunks.append(
            (
                "chunks",
                (
                    chunk_info["filename"],
                    chunk_path.read_bytes(),
                    "application/octet-stream"
                )
            )
        )

    return {
        "manifest": manifest,
        "chunks": chunks,
        "encrypted_dir": encrypted_dir
    }


def test_health_endpoint():

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_valid_encrypted_upload_is_accepted(encrypted_upload):

    response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(
                encrypted_upload["manifest"]
            )
        },
        files=encrypted_upload["chunks"]
    )

    assert response.status_code == 201
    assert "upload_id" in response.json()


def test_invalid_manifest_is_rejected(encrypted_upload):

    invalid_manifest = encrypted_upload["manifest"].copy()
    invalid_manifest["total_chunks"] = -1

    response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(invalid_manifest)
        },
        files=encrypted_upload["chunks"]
    )

    assert response.status_code == 400


def test_missing_encrypted_chunk_is_rejected(encrypted_upload):

    incomplete_chunks = encrypted_upload["chunks"][:-1]

    response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(
                encrypted_upload["manifest"]
            )
        },
        files=incomplete_chunks
    )

    assert response.status_code == 400


def test_tampered_encrypted_chunk_is_rejected(encrypted_upload):

    tampered_chunks = list(encrypted_upload["chunks"])

    field_name, file_data = tampered_chunks[0]

    filename, content, content_type = file_data

    tampered_content = bytearray(content)
    tampered_content[0] ^= 0x01

    tampered_chunks[0] = (
        field_name,
        (
            filename,
            bytes(tampered_content),
            content_type
        )
    )

    response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(
                encrypted_upload["manifest"]
            )
        },
        files=tampered_chunks
    )

    assert response.status_code == 400


def test_unexpected_encrypted_chunk_is_rejected(encrypted_upload):

    unexpected_chunks = list(encrypted_upload["chunks"])

    unexpected_chunks.append(
        (
            "chunks",
            (
                "unexpected.bin",
                b"unexpected data",
                "application/octet-stream"
            )
        )
    )

    response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(
                encrypted_upload["manifest"]
            )
        },
        files=unexpected_chunks
    )

    assert response.status_code == 400
