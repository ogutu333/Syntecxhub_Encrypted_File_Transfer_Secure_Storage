import json
import hashlib
import stat
import io
import zipfile
import uuid

import pytest

from fastapi.testclient import TestClient

from client.transfer import encrypt_file, decrypt_file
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

def test_oversized_encrypted_chunk_is_rejected(encrypted_upload):

    oversized_chunks = list(encrypted_upload["chunks"])

    field_name, file_data = oversized_chunks[0]
    filename, content, content_type = file_data

    oversized_chunks[0] = (
        field_name,
        (
            filename,
            content + b"\x00",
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
        files=oversized_chunks
    )

    assert response.status_code == 400

def test_failed_upload_leaves_no_partial_storage(encrypted_upload):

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

    storage_dir = encrypted_upload["encrypted_dir"].parent / "uploads"

    assert response.status_code == 400
    assert storage_dir.exists()
    assert list(storage_dir.iterdir()) == []

def test_duplicate_chunk_filename_is_rejected(encrypted_upload):

    duplicate_chunks = list(encrypted_upload["chunks"])

    field_name, file_data = duplicate_chunks[0]

    duplicate_chunks.append(
        (field_name, file_data)
    )

    response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(
                encrypted_upload["manifest"]
            )
        },
        files=duplicate_chunks
    )

    assert response.status_code == 400

def test_successful_upload_stores_encrypted_data(encrypted_upload):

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

    upload_id = response.json()["upload_id"]

    from server.main import UPLOAD_STORAGE_DIR

    stored_dir = UPLOAD_STORAGE_DIR / upload_id

    assert stored_dir.exists()
    assert (stored_dir / "manifest.json").exists()

    for chunk_info in encrypted_upload["manifest"]["chunks"]:

        stored_chunk = stored_dir / chunk_info["filename"]

        original_chunk = (
            encrypted_upload["encrypted_dir"]
            / chunk_info["filename"]
        )

        assert stored_chunk.read_bytes() == original_chunk.read_bytes()

def test_uploaded_files_have_restricted_permissions(encrypted_upload):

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

    from server.main import UPLOAD_STORAGE_DIR

    stored_dir = (
        UPLOAD_STORAGE_DIR / response.json()["upload_id"]
    )

    assert stat.S_IMODE(stored_dir.stat().st_mode) == 0o700

    for stored_file in stored_dir.iterdir():
        assert stat.S_IMODE(stored_file.stat().st_mode) == 0o600

def test_download_returns_valid_encrypted_upload_zip(encrypted_upload):
    upload_response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(encrypted_upload["manifest"])
        },
        files=encrypted_upload["chunks"]
    )

    assert upload_response.status_code == 201

    upload_id = upload_response.json()["upload_id"]

    response = client.get(f"/uploads/{upload_id}")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"

    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        names = archive.namelist()

        assert "manifest.json" in names

        for chunk in encrypted_upload["manifest"]["chunks"]:
            filename = chunk["filename"]

            assert filename in names

            original_chunk = (
                encrypted_upload["encrypted_dir"] / filename
            ).read_bytes()

            assert archive.read(filename) == original_chunk

        assert archive.read("manifest.json") == json.dumps(
            encrypted_upload["manifest"],
            indent=4
        ).encode("utf-8")

def test_download_rejects_invalid_upload_id():
    response = client.get("/uploads/not-a-valid-uuid")

    assert response.status_code == 400

def test_download_rejects_missing_upload(encrypted_upload):
    missing_id = str(uuid.uuid4())

    response = client.get(f"/uploads/{missing_id}")

    assert response.status_code == 404

def test_download_rejects_tampered_stored_chunk(encrypted_upload):
    upload_response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(encrypted_upload["manifest"])
        },
        files=encrypted_upload["chunks"]
    )

    assert upload_response.status_code == 201

    upload_id = upload_response.json()["upload_id"]

    from server.main import UPLOAD_STORAGE_DIR

    stored_dir = UPLOAD_STORAGE_DIR / upload_id

    chunk_filename = encrypted_upload["manifest"]["chunks"][0]["filename"]
    chunk_path = stored_dir / chunk_filename

    chunk_path.write_bytes(b"tampered encrypted data")

    response = client.get(f"/uploads/{upload_id}")

    assert response.status_code == 500

def test_end_to_end_encrypted_file_transfer(encrypted_upload, tmp_path):
    original_file = tmp_path / "confidential.txt"
    original_data = original_file.read_bytes()

    key = b"T" * 32

    # Upload encrypted data.
    upload_response = client.post(
        "/uploads",
        data={
            "manifest": json.dumps(encrypted_upload["manifest"])
        },
        files=encrypted_upload["chunks"]
    )

    assert upload_response.status_code == 201

    upload_id = upload_response.json()["upload_id"]

    # Download the encrypted archive.
    download_response = client.get(f"/uploads/{upload_id}")

    assert download_response.status_code == 200

    # Extract the downloaded archive.
    downloaded_dir = tmp_path / "downloaded"
    downloaded_dir.mkdir()

    with zipfile.ZipFile(io.BytesIO(download_response.content)) as archive:
        archive.extractall(downloaded_dir)

    # Decrypt the downloaded encrypted files.
    recovered_file = tmp_path / "recovered.txt"

    decrypt_file(
        downloaded_dir,
        recovered_file,
        key
    )

    # Verify the recovered file matches the original.
    recovered_hash = hashlib.sha256(
        recovered_file.read_bytes()
    ).hexdigest()

    original_hash = hashlib.sha256(original_data).hexdigest()

    assert recovered_hash == original_hash
    assert recovered_file.read_bytes() == original_data
