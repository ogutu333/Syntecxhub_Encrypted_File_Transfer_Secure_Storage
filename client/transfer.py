import re
import json
import hashlib
import os
import tempfile
import stat

from pathlib import Path

from client.encryption import encrypt_data, decrypt_data
from crypto.key_derivation import derive_keys
from crypto.manifest_auth import (
    create_manifest_hmac,
    verify_manifest_hmac
)

CHUNK_SIZE = 1024 * 1024  # 1 MB
MAX_MANIFEST_SIZE = 10 * 1024 * 1024  # 10 MB
MAX_FILE_SIZE = 1024 * 1024 * 1024  # 1 GB
MAX_CHUNKS = 1024
MAX_ENCRYPTED_CHUNK_SIZE = CHUNK_SIZE + 16

def _open_regular_file(file_path):
    """
    Open a regular file without following symbolic links.

    Verify the opened file descriptor rather than relying
    only on a check of the file's pathname.
    """

    file_descriptor = os.open(
        file_path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    try:
        file_info = os.fstat(file_descriptor)

        if not stat.S_ISREG(file_info.st_mode):
            raise ValueError("Expected a regular file.")

        return os.fdopen(file_descriptor, "rb")

    except Exception:
        os.close(file_descriptor)
        raise

def _create_private_file(file_path, mode="wb"):
    """
    Create a new file with owner-only permissions.

    O_EXCL prevents overwriting an existing file.
    Mode 0o600 restricts access to the owner.
    """

    file_descriptor = os.open(
        file_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    return os.fdopen(file_descriptor, mode)

def _validate_directory(directory, description):
    """
    Validate that a path is an existing real directory
    or a non-existing directory that can be created.

    Reject symbolic links and non-directory paths.
    """

    directory = Path(directory)

    if directory.is_symlink():
        raise ValueError(
            f"{description} must not be a symbolic link."
        )

    if directory.exists() and not directory.is_dir():
        raise ValueError(
            f"{description} must be a directory."
        )

    return directory

def validate_manifest_structure(manifest):
    """
    Validate manifest structure and metadata types.

    This function checks data format and consistency.
    Cryptographic authenticity is checked separately using HMAC.
    """

    if not isinstance(manifest, dict):
        raise ValueError("Invalid manifest structure.")

    required_fields = {
        "algorithm",
        "key_derivation",
        "authentication",
        "salt",
        "chunk_size",
        "total_chunks",
        "original_size",
        "original_sha256",
        "chunks",
        "hmac",
    }

    if not required_fields.issubset(manifest):
        raise ValueError("Invalid manifest structure.")

    if type(manifest["chunk_size"]) is not int:
        raise ValueError("Invalid manifest structure.")

    if manifest["chunk_size"] != CHUNK_SIZE:
        raise ValueError("Invalid manifest structure.")

    if type(manifest["total_chunks"]) is not int:
        raise ValueError("Invalid manifest structure.")

    if type(manifest["original_size"]) is not int:
        raise ValueError("Invalid manifest structure.")

    if manifest["total_chunks"] < 0 or manifest["original_size"] < 0:
        raise ValueError("Invalid manifest structure.")

    if manifest["original_size"] > MAX_FILE_SIZE:
        raise ValueError("Invalid manifest structure.")

    if manifest["total_chunks"] > MAX_CHUNKS:
        raise ValueError("Invalid manifest structure.")

    if not isinstance(manifest["chunks"], list):
        raise ValueError("Invalid manifest structure.")

    if manifest["total_chunks"] != len(manifest["chunks"]):
        raise ValueError("Invalid manifest structure.")

    if not isinstance(manifest["original_sha256"], str):
        raise ValueError("Invalid manifest structure.")

    if not re.fullmatch(r"[0-9a-f]{64}", manifest["original_sha256"]):
        raise ValueError("Invalid manifest structure.")

    if not isinstance(manifest["hmac"], str):
        raise ValueError("Invalid manifest structure.")

    if not re.fullmatch(r"[0-9a-f]{64}", manifest["hmac"]):
        raise ValueError("Invalid manifest structure.")

    for index, chunk in enumerate(manifest["chunks"]):

        if not isinstance(chunk, dict):
            raise ValueError("Invalid manifest structure.")

        required_chunk_fields = {
            "index",
            "filename",
            "nonce",
            "size",
            "sha256",
        }

        if not required_chunk_fields.issubset(chunk):
            raise ValueError("Invalid manifest structure.")

        if type(chunk["index"]) is not int or chunk["index"] != index:
            raise ValueError("Invalid manifest structure.")

        if type(chunk["size"]) is not int:
            raise ValueError("Invalid manifest structure.")

        if chunk["size"] <= 0 or chunk["size"] > CHUNK_SIZE:
            raise ValueError("Invalid manifest structure.")

        if not isinstance(chunk["filename"], str):
            raise ValueError("Invalid manifest structure.")

        if not isinstance(chunk["nonce"], str):
            raise ValueError("Invalid manifest structure.")

        if not re.fullmatch(r"[0-9a-f]{24}", chunk["nonce"]):
            raise ValueError("Invalid manifest structure.")

        if not isinstance(chunk["sha256"], str):
            raise ValueError("Invalid manifest structure.")

        if not re.fullmatch(r"[0-9a-f]{64}", chunk["sha256"]):
            raise ValueError("Invalid manifest structure.")

    original_size = manifest["original_size"]
    total_chunks = manifest["total_chunks"]
    chunks = manifest["chunks"]

    # Calculate how many chunks the original file should require.
    expected_chunks = (
        (original_size + CHUNK_SIZE - 1) // CHUNK_SIZE
    )

    if total_chunks != expected_chunks:
        raise ValueError("Invalid manifest structure.")

    # Confirm that all non-final chunks are exactly CHUNK_SIZE.
    for chunk in chunks[:-1]:
        if chunk["size"] != CHUNK_SIZE:
            raise ValueError("Invalid manifest structure.")

    # Confirm that the final chunk has the expected size.
    if total_chunks > 0:
        expected_last_chunk_size = (
            original_size - CHUNK_SIZE * (total_chunks - 1)
        )

        if chunks[-1]["size"] != expected_last_chunk_size:
            raise ValueError("Invalid manifest structure.")

    # Confirm that all chunk sizes add up to the original file size.
    if sum(chunk["size"] for chunk in chunks) != original_size:
        raise ValueError("Invalid manifest structure.")


def calculate_sha256(file_path):
    """
    Calculate the SHA-256 hash of a file
    without loading the entire file into memory.
    """

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            data = file.read(CHUNK_SIZE)

            if not data:
                break

            sha256.update(data)

    return sha256.hexdigest()


def encrypt_file(file_path, output_dir, key):
    """
    Encrypt a file in chunks using AES-256-GCM.

    Derive separate encryption and authentication keys
    using HKDF-SHA256.

    Authenticate the manifest using HMAC-SHA256.

    Remove files created during this operation if encryption fails.
    """

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError("Input file does not exist.")

    source = None
    created_files = []

    try:

        # Open the source without following symbolic links.
        source = _open_regular_file(file_path)

        output_dir = _validate_directory(
            output_dir,
            "Output directory"
        )

        # Enforce file and chunk limits before encryption begins.
        file_size = file_path.stat().st_size

        if file_size > MAX_FILE_SIZE:
            raise ValueError("File exceeds maximum size.")

        expected_chunks = (
            (file_size + CHUNK_SIZE - 1) // CHUNK_SIZE
        )

        if expected_chunks > MAX_CHUNKS:
            raise ValueError("File exceeds maximum chunk count.")

        if output_dir.exists() and any(output_dir.iterdir()):
            raise FileExistsError(
                "Output directory must be empty."
            )

        output_dir.mkdir(parents=True, exist_ok=True)

        # Generate a unique salt for this file.
        salt = os.urandom(16)

        # Derive separate encryption and authentication keys.
        encryption_key, authentication_key = derive_keys(
            key,
            salt
        )

        chunks_metadata = []
        total_chunks = 0
        original_size = 0
        original_sha256 = hashlib.sha256()

        with source:

            while True:
                chunk = source.read(CHUNK_SIZE)

                if not chunk:
                    break

                if original_size + len(chunk) > MAX_FILE_SIZE:
                    raise ValueError("File exceeds maximum size.")

                original_sha256.update(chunk)

                nonce, ciphertext = encrypt_data(
                    chunk,
                    encryption_key
                )

                chunk_filename = f"chunk_{total_chunks:06d}.bin"
                chunk_path = output_dir / chunk_filename

                with _create_private_file(chunk_path) as encrypted_file:
                    created_files.append(chunk_path)
                    encrypted_file.write(ciphertext)

                chunks_metadata.append({
                    "index": total_chunks,
                    "filename": chunk_filename,
                    "nonce": nonce.hex(),
                    "size": len(chunk),
                    "sha256": hashlib.sha256(
                        ciphertext
                    ).hexdigest()
                })

                original_size += len(chunk)
                total_chunks += 1

        manifest = {
            "algorithm": "AES-256-GCM",
            "key_derivation": "HKDF-SHA256",
            "authentication": "HMAC-SHA256",
            "salt": salt.hex(),
            "chunk_size": CHUNK_SIZE,
            "total_chunks": total_chunks,
            "original_size": original_size,
            "original_sha256": original_sha256.hexdigest(),
            "chunks": chunks_metadata
        }

        # Authenticate the complete manifest.
        manifest["hmac"] = create_manifest_hmac(
            manifest,
            authentication_key
        )

        manifest_path = output_dir / "manifest.json"

        with _create_private_file(
            manifest_path,
            mode="w"
        ) as manifest_file:
            created_files.append(manifest_path)
            json.dump(manifest, manifest_file, indent=4)

        return manifest

    except Exception:
        if source is not None:
            source.close()

        # Remove only files created by this encryption attempt.
        for created_file in reversed(created_files):
            try:
                created_file.unlink(missing_ok=True)
            except OSError:
                pass

        raise

def decrypt_file(input_dir, output_path, key):
    """
    Authenticate the manifest before trusting its metadata.

    Derive the encryption and authentication keys,
    verify the HMAC, then decrypt and reconstruct the file.
    """

    input_dir = _validate_directory(
        input_dir,
        "Input directory"
    )
    output_path = Path(output_path)

    manifest_path = input_dir / "manifest.json"

    # Read only the permitted manifest size plus one byte.
    with _open_regular_file(manifest_path) as manifest_file:
        manifest_data = manifest_file.read(MAX_MANIFEST_SIZE + 1)

    if len(manifest_data) > MAX_MANIFEST_SIZE:
        raise ValueError("Manifest exceeds maximum size.")

    try:
        manifest = json.loads(manifest_data)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError("Invalid manifest JSON.")

    # Validate the salt before deriving keys.
    try:
        salt = bytes.fromhex(manifest["salt"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("Invalid or missing manifest salt.")

    if len(salt) != 16:
        raise ValueError("Invalid manifest salt length.")

    # Derive the same keys used during encryption.
    encryption_key, authentication_key = derive_keys(
        key,
        salt
    )

    # Authenticate the manifest before using its metadata.
    if not verify_manifest_hmac(
        manifest,
        authentication_key
    ):
        raise ValueError("Manifest authentication failed.")

    # Validate the structure after successful authentication
    validate_manifest_structure(manifest)

    # Only trust manifest metadata after authentication.
    if manifest["algorithm"] != "AES-256-GCM":
        raise ValueError("Unsupported encryption algorithm.")

    if manifest["key_derivation"] != "HKDF-SHA256":
        raise ValueError("Unsupported key derivation method.")

    if manifest["authentication"] != "HMAC-SHA256":
        raise ValueError("Unsupported authentication method.")

    chunks = manifest["chunks"]

    if manifest["total_chunks"] != len(chunks):
        raise ValueError("Chunk count mismatch.")

    if output_path.exists():
        raise FileExistsError(
            "Output file already exists."
        )

    if not output_path.parent.exists():
        raise FileNotFoundError(
            "Output directory does not exist."
        )

    expected_indexes = list(range(len(chunks)))

    actual_indexes = [
        chunk["index"] for chunk in chunks
    ]

    if actual_indexes != expected_indexes:
        raise ValueError("Invalid chunk ordering.")

    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False
        ) as destination:

            temporary_path = Path(destination.name)

            total_size = 0

            for chunk_info in chunks:

                # Validate the chunk filename before accessing the filesystem.
                filename = chunk_info["filename"]

                expected_filename = f"chunk_{chunk_info['index']:06d}.bin"

                if (
                    not isinstance(filename, str)
                    or not re.fullmatch(r"chunk_\d{6}\.bin", filename)
                    or filename != expected_filename
                ):
                    raise ValueError("Invalid chunk filename.")

                chunk_path = input_dir / filename

                with _open_regular_file(chunk_path) as chunk_file:
                    ciphertext = chunk_file.read(
                        MAX_ENCRYPTED_CHUNK_SIZE + 1
                    )

                if len(ciphertext) > MAX_ENCRYPTED_CHUNK_SIZE:
                    raise ValueError(
                        "Encrypted chunk exceeds maximum size."
                    )

                actual_hash = hashlib.sha256(
                    ciphertext
                ).hexdigest()

                if actual_hash != chunk_info["sha256"]:
                    raise ValueError(
                        "Encrypted chunk integrity check failed."
                    )

                nonce = bytes.fromhex(chunk_info["nonce"])

                plaintext = decrypt_data(
                    nonce,
                    ciphertext,
                    encryption_key
                )

                if len(plaintext) != chunk_info["size"]:
                    raise ValueError(
                        "Decrypted chunk size mismatch."
                    )

                destination.write(plaintext)

                total_size += len(plaintext)

        if total_size != manifest["original_size"]:
            raise ValueError("Reconstructed file size mismatch.")

        actual_file_hash = calculate_sha256(temporary_path)

        if actual_file_hash != manifest["original_sha256"]:
            raise ValueError("Original file hash mismatch.")

        # Create the destination without overwriting an existing file.
        os.link(temporary_path, output_path)

        # Remove the temporary filename after successful linking.
        temporary_path.unlink()
        temporary_path = None

    except Exception:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise

    return {
        "status": "success",
        "total_chunks": len(chunks),
        "original_size": total_size,
        "sha256": actual_file_hash
    }

