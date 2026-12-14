import shutil
from pathlib import Path

from crypto.key_manager import (
    generate_master_key,
    protect_master_key,
    unlock_master_key,
)

from client.transfer import encrypt_file, decrypt_file


def encrypt_file_with_password(
    file_path,
    output_dir,
    key_file,
    password
):
    """
    Generate and protect a master key, then encrypt a file.
    """

    output_dir = Path(output_dir)
    key_file = Path(key_file)

    # Do not overwrite or interfere with existing data.
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(
            "Output directory must be empty."
        )

    if key_file.exists():
        raise FileExistError(
            "Key file already exists."
        )

    master_key = generate_master_key()

    protect_master_key(
        master_key,
        password,
        key_file
    )

    try:
        manifest = encrypt_file(
            file_path,
            output_dir,
            master_key
        )
    except Exception:
        # Remove encrypted artifacts created by this operation.
        if output_dir.exists():
            shutil.rmtree(output_dir)

        # Remove the protected key created by this operation.
        key_file.unlink(missing_ok=True)

        raise

    return manifest


def decrypt_file_with_password(
    input_dir,
    output_path,
    key_file,
    password
):
    """
    Unlock the master key and decrypt the file.
    """

    master_key = unlock_master_key(
        password,
        key_file
    )

    return decrypt_file(
        input_dir,
        output_path,
        master_key
    )
