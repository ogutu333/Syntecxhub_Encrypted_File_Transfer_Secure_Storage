import hashlib
import hmac
import json


def create_manifest_hmac(manifest, authentication_key):
    """
    Generate an HMAC-SHA256 signature for a manifest.

    The signature field is excluded from the data
    being authenticated.
    """

    manifest_data = {
        key: value
        for key, value in manifest.items()
        if key != "hmac"
    }

    serialized_manifest = json.dumps(
        manifest_data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    signature = hmac.new(
        authentication_key,
        serialized_manifest,
        hashlib.sha256
    ).hexdigest()

    return signature


def verify_manifest_hmac(manifest, authentication_key):
    """
    Verify the HMAC-SHA256 signature of a manifest.

    Returns False if the signature is missing or invalid.
    """

    supplied_signature = manifest.get("hmac")

    if not isinstance(supplied_signature, str):
        return False

    expected_signature = create_manifest_hmac(
        manifest,
        authentication_key
    )

    return hmac.compare_digest(
        supplied_signature,
        expected_signature
    )
