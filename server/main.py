import hashlib
import json
import os
import re
import shutil
import tempfile
import uuid

from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile

from client.transfer import (
    validate_manifest_structure,
    MAX_MANIFEST_SIZE,
    MAX_ENCRYPTED_CHUNK_SIZE,
)


UPLOAD_STORAGE_DIR = (
    Path(__file__).resolve().parent.parent
    / "storage"
    / "uploads"
)

READ_SIZE = 64 * 1024

app = FastAPI(
    title="Encrypted File Transfer API",
    description=(
        "A secure file transfer service "
        "that stores encrypted file data."
    ),
    version="1.0.0",
)


def reject_duplicate_json_keys(pairs):
    """Reject duplicate keys in uploaded JSON."""

    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")

        result[key] = value

    return result


def validate_upload_manifest(manifest):
    """Validate manifest structure and supported algorithms."""

    validate_manifest_structure(manifest)

    if manifest["algorithm"] != "AES-256-GCM":
        raise ValueError("Unsupported encryption algorithm.")

    if manifest["key_derivation"] != "HKDF-SHA256":
        raise ValueError("Unsupported key derivation algorithm.")

    if manifest["authentication"] != "HMAC-SHA256":
        raise ValueError("Unsupported authentication algorithm.")

    if not isinstance(manifest["salt"], str):
        raise ValueError("Invalid manifest salt.")

    if not re.fullmatch(r"[0-9a-f]{32}", manifest["salt"]):
        raise ValueError("Invalid manifest salt.")

    for index, chunk in enumerate(manifest["chunks"]):
        expected_filename = f"chunk_{index:06d}.bin"

        if chunk["filename"] != expected_filename:
            raise ValueError("Invalid chunk filename.")


@app.get("/health")
async def health_check():
    """Confirm that the API is running."""

    return {
        "status": "healthy",
        "service": "encrypted-file-transfer-api"
    }


@app.post("/uploads", status_code=201)
async def upload_encrypted_file(
    manifest: str = Form(...),
    chunks: list[UploadFile] = File(default=[]),
):
    """Accept and securely store encrypted file chunks."""

    if len(manifest.encode("utf-8")) > MAX_MANIFEST_SIZE:
        raise HTTPException(
            status_code=400,
            detail="Manifest exceeds maximum size."
        )

    try:
        parsed_manifest = json.loads(
            manifest,
            object_pairs_hook=reject_duplicate_json_keys
        )

        validate_upload_manifest(parsed_manifest)

    except (ValueError, TypeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=400,
            detail="Invalid upload manifest."
        )

    expected_chunks = {
        item["filename"]: item
        for item in parsed_manifest["chunks"]
    }

    uploaded_names = [item.filename for item in chunks]

    if len(uploaded_names) != len(set(uploaded_names)):
        raise HTTPException(
            status_code=400,
            detail="Duplicate uploaded chunk."
        )

    if set(uploaded_names) != set(expected_chunks):
        raise HTTPException(
            status_code=400,
            detail="Missing or unexpected encrypted chunks."
        )

    storage_root = UPLOAD_STORAGE_DIR

    try:
        storage_root.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700
        )

        if storage_root.is_symlink() or not storage_root.is_dir():
            raise OSError("Invalid storage directory.")

        os.chmod(storage_root, 0o700)

    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Upload storage is unavailable."
        )

    upload_id = str(uuid.uuid4())

    staging_dir = None

    try:
        staging_dir = Path(
            tempfile.mkdtemp(
                prefix=".upload-",
                dir=storage_root
            )
        )

        os.chmod(staging_dir, 0o700)

        for uploaded_file in chunks:
            filename = uploaded_file.filename
            metadata = expected_chunks[filename]

            expected_size = metadata["size"] + 16

            if expected_size > MAX_ENCRYPTED_CHUNK_SIZE:
                raise ValueError("Encrypted chunk exceeds size limit.")

            destination = staging_dir / filename

            file_descriptor = os.open(
                destination,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600
            )

            digest = hashlib.sha256()
            received_size = 0

            try:
                with os.fdopen(file_descriptor, "wb") as output:
                    while True:
                        data = await uploaded_file.read(READ_SIZE)

                        if not data:
                            break

                        received_size += len(data)

                        if received_size > expected_size:
                            raise ValueError(
                                "Encrypted chunk exceeds expected size."
                            )

                        digest.update(data)
                        output.write(data)

            except Exception:
                # The staging directory is removed below.
                raise

            if received_size != expected_size:
                raise ValueError("Invalid encrypted chunk size.")

            if digest.hexdigest() != metadata["sha256"]:
                raise ValueError("Encrypted chunk hash mismatch.")

        manifest_path = staging_dir / "manifest.json"

        manifest_descriptor = os.open(
            manifest_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )

        with os.fdopen(manifest_descriptor, "w", encoding="utf-8") as output:
            json.dump(parsed_manifest, output, indent=4)

        final_directory = storage_root / upload_id

        # Publish the completed upload without overwriting an existing ID.
        os.rename(staging_dir, final_directory)
        staging_dir = None

        return {
            "status": "accepted",
            "upload_id": upload_id
        }

    except (ValueError, OSError):
        raise HTTPException(
            status_code=400,
            detail="Upload validation or storage failed."
        )

    finally:
        if staging_dir is not None:
            shutil.rmtree(staging_dir, ignore_errors=True)

