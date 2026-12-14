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

    If encryption fails, remove artifacts created by this operation
    while preserving output directory that already existed.
    """

    output_dir = Path(output_dir)
    key_file = Path(key_file)

    # Remember whether the output directory existed beforehand.
    output_dir_existed = output_dir.exists()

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
        # Remove artifacts created during the failed encryption
        if output_dir.exists():
            if not output_dir_existed:
                # The directory was created by this operation
                shutil.rmtree(output_dir)
            else:
                # Preserve the original empty directory
                # Remove only the contents created during this operation
                for artifact in output_dir.iterdir():
                    if artifact.is_symlink() or artifact.is_file():
                        artifact.unlink()
                    elif artifact.is_dir():
                        shutil.rmtree(artifact)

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
