import pytest

from pathlib import Path

from client.encryption import generate_key
from client.transfer import encrypt_file, decrypt_file


def test_file_chunking_and_reconstruction(tmp_path):

    original = tmp_path / "original.txt"

    original.write_bytes(
        b"A" * (1024 * 1024 * 2 + 500)
    )

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"

    key = generate_key()

    manifest = encrypt_file(
        original,
        encrypted_dir,
        key
    )

    assert manifest["total_chunks"] == 3

    result = decrypt_file(
        encrypted_dir,
        reconstructed,
        key
    )

    assert result["status"] == "success"

    assert reconstructed.read_bytes() == original.read_bytes()


def test_encrypted_chunks_are_different(tmp_path):

    original = tmp_path / "sample.txt"
    original.write_bytes(b"Confidential information.")

    encrypted_dir = tmp_path / "encrypted"

    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    encrypted_chunk = (
        encrypted_dir / "chunk_000000.bin"
    ).read_bytes()

    assert encrypted_chunk != original.read_bytes()


def test_empty_file_reconstruction(tmp_path):

    original = tmp_path / "empty.txt"
    original.write_bytes(b"")

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"

    key = generate_key()

    manifest = encrypt_file(
        original,
        encrypted_dir,
        key
    )

    assert manifest["total_chunks"] == 0

    decrypt_file(
        encrypted_dir,
        reconstructed,
        key
    )

    assert reconstructed.read_bytes() == b""


def test_modified_chunk_is_rejected(tmp_path):

    original = tmp_path / "sample.txt"
    original.write_bytes(b"Important security evidence.")

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"

    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    chunk_path = encrypted_dir / "chunk_000000.bin"

    tampered = bytearray(chunk_path.read_bytes())
    tampered[0] ^= 1

    chunk_path.write_bytes(tampered)

    with pytest.raises(ValueError, match="integrity"):
        decrypt_file(
            encrypted_dir,
            reconstructed,
            key
        )

    assert not reconstructed.exists()


def test_wrong_key_cannot_reconstruct_file(tmp_path):

    original = tmp_path / "sample.txt"
    original.write_bytes(b"Sensitive information.")

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"

    key = generate_key()
    wrong_key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    with pytest.raises(
        ValueError,
        match="Manifest authentication failed"
    ):
        decrypt_file(
            encrypted_dir,
            reconstructed,
            wrong_key
        )

    assert not reconstructed.exists()

def test_oversized_file_rejected_before_encryption(tmp_path):
    from client.transfer import MAX_FILE_SIZE

    source_file = tmp_path / "oversized.bin"
    output_dir = tmp_path / "encrypted"

    with open(source_file, "wb") as source:
        source.truncate(MAX_FILE_SIZE + 1)

    with pytest.raises(ValueError, match="File exceeds maximum size"):
        encrypt_file(source_file, output_dir, generate_key())

    assert not output_dir.exists()

def test_decryption_failure_removes_temporary_file(tmp_path):

    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential security evidence.")

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"

    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    # Modify the encrypted chunk to trigger an integrity failure.
    chunk_path = encrypted_dir / "chunk_000000.bin"

    tampered = bytearray(chunk_path.read_bytes())
    tampered[0] ^= 1

    chunk_path.write_bytes(tampered)

    with pytest.raises(ValueError, match="integrity"):
        decrypt_file(
            encrypted_dir,
            reconstructed,
            key
        )

    # Confirm that no incomplete output remains.
    assert not reconstructed.exists()

    # Confirm that no temporary file remains.
    temporary_files = list(
        tmp_path.glob(".reconstructed.txt.*.tmp")
    )

    assert temporary_files == []


def test_encryption_failure_removes_partial_output(tmp_path, monkeypatch):

    import client.transfer as transfer

    original = tmp_path / "original.bin"
    original.write_bytes(
        b"A" * (transfer.CHUNK_SIZE + 100)
    )

    original_hash = transfer.calculate_sha256(original)

    encrypted_dir = tmp_path / "encrypted"
    key = generate_key()

    real_encrypt_data = transfer.encrypt_data
    call_count = 0

    def fail_on_second_chunk(data, encryption_key):
        nonlocal call_count
        call_count += 1

        if call_count == 2:
            raise RuntimeError("Simulated encryption failure.")

        return real_encrypt_data(data, encryption_key)

    monkeypatch.setattr(
        transfer,
        "encrypt_data",
        fail_on_second_chunk
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated encryption failure"
    ):
        encrypt_file(original, encrypted_dir, key)

    assert list(encrypted_dir.iterdir()) == []
    assert transfer.calculate_sha256(original) == original_hash


def test_file_growth_during_encryption_is_rejected(tmp_path, monkeypatch):

    import client.transfer as transfer

    original = tmp_path / "growing_file.bin"

    original.write_bytes(b"A" * transfer.CHUNK_SIZE)

    encrypted_dir = tmp_path / "encrypted"

    # Set a limit slightly above the initial file size.
    monkeypatch.setattr(
        transfer,
        "MAX_FILE_SIZE",
        transfer.CHUNK_SIZE + 50
    )

    real_encrypt_data = transfer.encrypt_data
    file_extended = False

    def extend_file_after_first_chunk(data, encryption_key):
        nonlocal file_extended

        if not file_extended:
            file_extended = True

            with open(original, "ab") as source:
                source.write(b"B" * 100)

        return real_encrypt_data(data, encryption_key)

    monkeypatch.setattr(
        transfer,
        "encrypt_data",
        extend_file_after_first_chunk
    )

    with pytest.raises(
        ValueError,
        match="File exceeds maximum size"
    ):
        encrypt_file(original, encrypted_dir, generate_key())

    assert list(encrypted_dir.iterdir()) == []

def test_manifest_write_failure_removes_partial_output(
    tmp_path,
    monkeypatch
):
    import client.transfer as transfer

    original = tmp_path / "original.txt"
    original.write_bytes(b"Sensitive test data" * 100)

    original_hash = transfer.calculate_sha256(original)

    encrypted_dir = tmp_path / "encrypted"

    def fail_during_manifest_write(manifest, file_object, **kwargs):
        file_object.write('{"partial":')
        raise OSError("Simulated manifest write failure.")

    monkeypatch.setattr(
        transfer.json,
        "dump",
        fail_during_manifest_write
    )

    with pytest.raises(
        OSError,
        match="Simulated manifest write failure"
    ):
        encrypt_file(
            original,
            encrypted_dir,
            generate_key()
        )

    # No partial encrypted files should remain.
    assert list(encrypted_dir.iterdir()) == []

    # The original file must remain unchanged.
    assert transfer.calculate_sha256(original) == original_hash


def test_manifest_hash_matches_data_actually_encrypted(tmp_path, monkeypatch):
    import hashlib
    import client.transfer as transfer

    original = tmp_path / "changing_source.bin"
    original_data = (
        b"A" * transfer.CHUNK_SIZE
        + b"B" * 100
    )
    original.write_bytes(original_data)

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.bin"
    key = generate_key()

    real_encrypt_data = transfer.encrypt_data
    modified = False

    def modify_source_after_first_read(data, encryption_key):
        nonlocal modified

        if not modified:
            modified = True

            with open(original, "r+b") as source:
                source.write(b"C" * transfer.CHUNK_SIZE)

        return real_encrypt_data(data, encryption_key)

    monkeypatch.setattr(
        transfer,
        "encrypt_data",
        modify_source_after_first_read
    )

    manifest = transfer.encrypt_file(
        original,
        encrypted_dir,
        key
    )

    transfer.decrypt_file(
        encrypted_dir,
        reconstructed,
        key
    )

    assert reconstructed.read_bytes() == original_data

    assert manifest["original_sha256"] == hashlib.sha256(
        original_data
    ).hexdigest()


def test_existing_output_file_is_preserved(tmp_path):
    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential original data.")

    encrypted_dir = tmp_path / "encrypted"
    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    reconstructed = tmp_path / "reconstructed.txt"
    existing_data = b"Do not overwrite this file."
    reconstructed.write_bytes(existing_data)

    with pytest.raises(
        FileExistsError,
        match="Output file already exists"
    ):
        decrypt_file(
            encrypted_dir,
            reconstructed,
            key
        )

    assert reconstructed.read_bytes() == existing_data


def test_destination_created_during_decryption_is_preserved(
    tmp_path, monkeypatch
):
    import client.transfer as transfer

    original = tmp_path / "original.txt"
    original_data = b"Verified encrypted content."
    original.write_bytes(original_data)

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"
    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    competing_data = b"Another process created this file."

    real_link = transfer.os.link

    def create_destination_before_link(source, destination):
        Path(destination).write_bytes(competing_data)
        return real_link(source, destination)

    monkeypatch.setattr(
        transfer.os,
        "link",
        create_destination_before_link
    )

    with pytest.raises(FileExistsError):
        transfer.decrypt_file(
            encrypted_dir,
            reconstructed,
            key
        )

    assert reconstructed.read_bytes() == competing_data

    # The failed operation must also clean up its temporary file.
    assert not list(
        tmp_path.glob(".reconstructed.txt.*.tmp")
    )

def test_encrypted_files_have_restrictive_permissions(tmp_path):

    import stat

    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential security information.")

    encrypted_dir = tmp_path / "encrypted"

    encrypt_file(
        original,
        encrypted_dir,
        generate_key()
    )

    chunk_path = encrypted_dir / "chunk_000000.bin"
    manifest_path = encrypted_dir / "manifest.json"

    chunk_permissions = stat.S_IMODE(
        chunk_path.stat().st_mode
    )

    manifest_permissions = stat.S_IMODE(
        manifest_path.stat().st_mode
    )

    assert chunk_permissions == 0o600
    assert manifest_permissions == 0o600

def test_decrypted_file_has_restrictive_permissions(tmp_path):

    import stat

    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential reconstructed data.")

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"

    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    decrypt_file(
        encrypted_dir,
        reconstructed,
        key
    )

    output_permissions = stat.S_IMODE(
        reconstructed.stat().st_mode
    )

    assert output_permissions == 0o600
    assert reconstructed.read_bytes() == original.read_bytes()

def test_oversized_encrypted_chunk_is_rejected(tmp_path):

    import client.transfer as transfer

    original = tmp_path / "original.txt"
    original.write_bytes(b"Confidential data.")

    encrypted_dir = tmp_path / "encrypted"
    reconstructed = tmp_path / "reconstructed.txt"

    key = generate_key()

    encrypt_file(original, encrypted_dir, key)

    chunk_path = encrypted_dir / "chunk_000000.bin"

    # Simulate an unexpectedly oversized encrypted chunk.
    with open(chunk_path, "wb") as chunk_file:
        chunk_file.truncate(
            transfer.MAX_ENCRYPTED_CHUNK_SIZE + 1
        )

    with pytest.raises(
        ValueError,
        match="Encrypted chunk exceeds maximum size"
    ):
        decrypt_file(
            encrypted_dir,
            reconstructed,
            key
        )

    assert not reconstructed.exists()

    assert not list(
        tmp_path.glob(".reconstructed.txt.*.tmp")
    )
