from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import zipfile
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


class SupervisorSecurityService:
    """Primitives cryptographiques strictes (Zero-Trust) pour melodi_supervisor_center :
    - Hachage SHA-256 constant-time (OTP, API keys)
    - Chiffrement au repos Fernet (AES-128-CBC + HMAC-SHA256) des secrets partagés
    - Signature & vérification HMAC-SHA256 des requêtes agents + fenêtre ±60s + nonces anti-replay
    - Signature HMAC-SHA256 des manifestes de cluster
    - Scan anti-Zip-Slip et calcul SHA-256 des archives ZIP
    """

    TIMESTAMP_SKEW_SECONDS = 60
    NONCE_TTL_SECONDS = 120
    MAX_ARTIFACT_BYTES = 256 * 1024 * 1024  # 256 MB

    def __init__(self, master_secret: str):
        raw = (master_secret or "melodi-default-secret").encode("utf-8")
        key_bytes = hashlib.pbkdf2_hmac("sha256", raw, b"melodi_supervisor_fernet_salt_v1", 100_000, dklen=32)
        self._fernet = Fernet(base64.urlsafe_b64encode(key_bytes))
        self._nonces: dict[str, float] = {}

    @staticmethod
    def generate_otp_token() -> str:
        return f"msup_otp_{secrets.token_urlsafe(32)}"

    @staticmethod
    def generate_api_key() -> str:
        return f"msup_key_{secrets.token_urlsafe(32)}"

    @staticmethod
    def generate_shared_secret() -> str:
        return secrets.token_urlsafe(48)

    @staticmethod
    def sha256_text(value: str) -> str:
        return hashlib.sha256((value or "").encode("utf-8")).hexdigest()

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data or b"").hexdigest()

    @staticmethod
    def sha256_file(file_path: str) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def encrypt_secret(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt_secret(self, ciphertext: str) -> str | None:
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except (InvalidToken, Exception):
            return None

    @staticmethod
    def canonical_request_string(
        method: str,
        path: str,
        timestamp: str,
        nonce: str,
        body_bytes: bytes,
    ) -> str:
        body_hash = hashlib.sha256(body_bytes or b"").hexdigest()
        return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_hash}"

    @classmethod
    def sign_request(
        cls,
        shared_secret: str,
        method: str,
        path: str,
        timestamp: str,
        nonce: str,
        body_bytes: bytes = b"",
    ) -> str:
        canonical = cls.canonical_request_string(method, path, timestamp, nonce, body_bytes)
        return hmac.new(shared_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def _prune_nonces(self, now: float) -> None:
        expired = [k for k, exp in self._nonces.items() if exp <= now]
        for k in expired:
            self._nonces.pop(k, None)

    def verify_request_signature(
        self,
        *,
        shared_secret: str,
        method: str,
        path: str,
        timestamp: str,
        nonce: str,
        signature: str,
        body_bytes: bytes = b"",
        now: float | None = None,
    ) -> tuple[bool, str]:
        if not timestamp or not nonce or not signature:
            return False, "En-têtes de signature HMAC manquants (timestamp, nonce ou signature)."

        current_time = time.time() if now is None else float(now)
        try:
            ts_val = float(timestamp)
        except (ValueError, TypeError):
            return False, "Timestamp de signature invalide."

        if abs(current_time - ts_val) > self.TIMESTAMP_SKEW_SECONDS:
            return False, "Requête expirée (fenêtre anti-replay ±60s dépassée)."

        self._prune_nonces(current_time)
        if nonce in self._nonces:
            return False, "Nonce déjà utilisé (tentative de rejeu détectée)."

        expected = self.sign_request(shared_secret, method, path, timestamp, nonce, body_bytes)
        if not hmac.compare_digest(expected, signature.strip().lower()):
            return False, "Signature HMAC-SHA256 invalide."

        self._nonces[nonce] = current_time + self.NONCE_TTL_SECONDS
        return True, "ok"

    @staticmethod
    def sign_manifest(shared_secret: str, manifest_payload: dict[str, Any]) -> str:
        canonical = json.dumps(manifest_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hmac.new(shared_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    @classmethod
    def verify_manifest_signature(cls, shared_secret: str, manifest_payload: dict[str, Any], signature: str) -> bool:
        if not signature:
            return False
        expected = cls.sign_manifest(shared_secret, manifest_payload)
        return hmac.compare_digest(expected, signature.strip().lower())

    @classmethod
    def validate_zip_archive(cls, zip_path: str) -> tuple[bool, str, dict[str, Any]]:
        """Vérifie qu'un fichier est un ZIP valide, sans Zip-Slip ni traversée de chemin."""
        if not os.path.isfile(zip_path):
            return False, "Archive introuvable.", {}

        size_bytes = os.path.getsize(zip_path)
        if size_bytes <= 0 or size_bytes > cls.MAX_ARTIFACT_BYTES:
            return False, f"Taille d'archive invalide ({size_bytes} octets).", {}

        if not zipfile.is_zipfile(zip_path):
            return False, "Le fichier n'est pas une archive ZIP valide.", {}

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                infos_meta: dict[str, Any] = {}
                for member in zf.infolist():
                    raw_name = member.filename
                    norm = os.path.normpath(raw_name)
                    if (
                        raw_name.startswith("/")
                        or raw_name.startswith("\\")
                        or norm.startswith("..")
                        or "/../" in f"/{raw_name}/"
                        or "\\..\\" in f"\\{raw_name}\\"
                        or ":" in raw_name.split("/")[0]
                    ):
                        return False, f"Archive rejetée (Zip-Slip détecté sur '{raw_name}').", {}
                    if os.path.basename(raw_name) == "infos.json" and not infos_meta:
                        try:
                            infos_meta = json.loads(zf.read(member).decode("utf-8"))
                        except Exception:
                            pass
        except zipfile.BadZipFile:
            return False, "Archive ZIP corrompue.", {}

        return True, "ok", {"size_bytes": size_bytes, "sha256": cls.sha256_file(zip_path), "infos": infos_meta}
