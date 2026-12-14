
import json
import hashlib

from pathlib import Path

from client.encryption import encrypt_data, decrypt_data


CHUNK_SIZE = 1024 * 1024  # 1 MB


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
    Read a file in chunks, encrypt each chunk,
    and save the encrypted chunks and manifest.
    """

    file_path = Path(file_path)
    output_dir = Path(output_dir)

    if not file_path.is_file():
        raise FileNotFoundError("Input file does not exist.")

    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(
            "Output directory must be empty."
        )

    output_dir.mkdir(parents=True, exist_ok=True)

    chunks_metadata = []
    total_chunks = 0
    original_size = 0

    with open(file_path, "rb") as source:

        while True:
            chunk = source.read(CHUNK_SIZE)

            if not chunk:
                break

            nonce, ciphertext = encrypt_data(chunk, key)

            chunk_filename = f"chunk_{total_chunks:06d}.bin"

            chunk_path = output_dir / chunk_filename

            with open(chunk_path, "xb") as encrypted_file:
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
        "chunk_size": CHUNK_SIZE,
        "total_chunks": total_chunks,
        "original_size": original_size,
        "original_sha256": calculate_sha256(file_path),
        "chunks": chunks_metadata
    }

    manifest_path = output_dir / "manifest.json"

    with open(manifest_path, "x") as manifest_file:
        json.dump(manifest, manifest_file, indent=4)

    return manifest


def decrypt_file(input_dir, output_path, key):
    """
    Verify and decrypt encrypted chunks,
    reconstructing the original file.
    """

    input_dir = Path(input_dir)
    output_path = Path(output_path)

    manifest_path = input_dir / "manifest.json"

    with open(manifest_path, "r") as manifest_file:
        manifest = json.load(manifest_file)

    chunks = manifest["chunks"]

    if manifest["algorithm"] != "AES-256-GCM":
        raise ValueError("Unsupported encryption algorithm.")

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

    temporary_path = output_path.with_name(
        output_path.name + ".tmp"
    )

    try:
        total_size = 0

        with open(temporary_path, "xb") as destination:

            for chunk_info in chunks:

                chunk_path = input_dir / chunk_info["filename"]

                ciphertext = chunk_path.read_bytes()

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
                    key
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

        temporary_path.replace(output_path)

    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise

    return {
        "status": "success",
        "total_chunks": len(chunks),
        "original_size": total_size,
        "sha256": actual_file_hash
    }
