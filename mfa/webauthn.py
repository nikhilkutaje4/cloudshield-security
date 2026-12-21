"""
WebAuthn (passkey / laptop fingerprint) helpers for the 3rd login factor.

Replaces the old mfa/fingerprint.py hash comparison. The fingerprint itself
never reaches the server: the laptop's reader (Windows Hello / Touch ID /
Android) unlocks a private key that stays on the device, and we only store
the matching PUBLIC key and verify signatures made with it.

This module is Flask-route-free on purpose (no circular imports with app.py).

Render fixes vs. the previous version
-------------------------------------
* WEBAUTHN_RP_ID / WEBAUTHN_ORIGIN are cleaned (whitespace, scheme, trailing "/").
* Behind Render's proxy the scheme/host come from X-Forwarded-* when present.
* DB values that come back as memoryview (Postgres BYTEA via psycopg2) or as
  base64url strings are coerced to bytes -- the webauthn library rejects them.
* sign_count of None is treated as 0.
"""
import os
from urllib.parse import urlparse

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

RP_NAME = "CloudSecurity Vault"

_LOCAL_HOSTS = ("localhost", "127.0.0.1")


def _to_bytes(value):
    """Coerce DB values (bytes / memoryview / bytearray / base64url str) to bytes."""
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (memoryview, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return base64url_to_bytes(value)
    raise TypeError(f"Unsupported credential value type: {type(value)!r}")


def rp_settings(request):
    """
    Return (rp_id, origin) for this deployment.

    Set WEBAUTHN_RP_ID and WEBAUTHN_ORIGIN on Render for production, e.g.
        WEBAUTHN_RP_ID=myapp.onrender.com
        WEBAUTHN_ORIGIN=https://myapp.onrender.com
    Without them we derive both from the request (fine for localhost and for
    Render's default *.onrender.com URL).
    """
    rp_id = (os.environ.get("WEBAUTHN_RP_ID") or "").strip()
    origin = (os.environ.get("WEBAUTHN_ORIGIN") or "").strip().rstrip("/")

    if rp_id and "://" in rp_id:          # user pasted a URL into RP_ID
        rp_id = urlparse(rp_id).hostname or rp_id
    rp_id = rp_id.split(":")[0].strip("/")

    if rp_id and origin:
        return rp_id, origin

    host_header = (
        request.headers.get("X-Forwarded-Host") or request.host or ""
    ).split(",")[0].strip()
    host = host_header.split(":")[0]
    is_local = host in _LOCAL_HOSTS

    if is_local:
        scheme = "http"
    else:
        # WebAuthn only works over https outside localhost.
        scheme = "https"

    return (rp_id or host), (origin or f"{scheme}://{host_header}")


def create_registration_options(request, user_row, existing_credential_ids):
    """Returns (challenge_b64, options_json_str)."""
    rp_id, _ = rp_settings(request)
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name=RP_NAME,
        user_id=f"user-{user_row['id']}".encode(),
        user_name=user_row["username"],
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=_to_bytes(cid))
            for cid in existing_credential_ids
        ],
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    return bytes_to_base64url(options.challenge), options_to_json(options)


def check_registration(request, credential_json, challenge_b64):
    """Returns (credential_id, public_key, sign_count). Raises on failure."""
    rp_id, origin = rp_settings(request)
    v = verify_registration_response(
        credential=credential_json,
        expected_challenge=base64url_to_bytes(challenge_b64),
        expected_rp_id=rp_id,
        expected_origin=origin,
        require_user_verification=True,
    )
    return v.credential_id, v.credential_public_key, v.sign_count


def create_login_options(request, credential_ids):
    """Returns (challenge_b64, options_json_str)."""
    rp_id, _ = rp_settings(request)
    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=_to_bytes(cid)) for cid in credential_ids
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return bytes_to_base64url(options.challenge), options_to_json(options)


def check_login(request, credential_json, challenge_b64, public_key, sign_count):
    """Returns the new sign_count. Raises on failure."""
    rp_id, origin = rp_settings(request)
    v = verify_authentication_response(
        credential=credential_json,
        expected_challenge=base64url_to_bytes(challenge_b64),
        expected_rp_id=rp_id,
        expected_origin=origin,
        credential_public_key=_to_bytes(public_key),
        credential_current_sign_count=int(sign_count or 0),
        require_user_verification=True,
    )
    return v.new_sign_count


def raw_id_bytes(credential_json):
    """credential id (bytes) from the browser's JSON, used to look the row up."""
    return base64url_to_bytes(credential_json["id"])
