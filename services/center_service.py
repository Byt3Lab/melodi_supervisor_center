from __future__ import annotations

import hmac
import json
import os
import re
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import desc
from werkzeug.utils import secure_filename

from core.orm import select
from core.service import Service
from core.utils.generate import gen_id_by_uuid4
from modules.melodi_supervisor_center.models.models import (
    SupervisorArtifactModel,
    SupervisorAuditLogModel,
    SupervisorClusterModel,
    SupervisorDeploymentModel,
    SupervisorDeploymentStepModel,
    SupervisorEnrollmentTokenModel,
    SupervisorInstanceModel,
)
from modules.melodi_supervisor_center.services.security_service import SupervisorSecurityService


class SupervisorCenterService(Service):
    _security_instances: dict[int, SupervisorSecurityService] = {}

    def get_security(self) -> SupervisorSecurityService:
        app_id = id(self.app)
        if app_id not in self._security_instances:
            secret = getattr(getattr(self.app, "config", None), "secret_key", "") or "melodi-supervisor-secret"
            self._security_instances[app_id] = SupervisorSecurityService(str(secret))
        return self._security_instances[app_id]

    def _artifacts_dir(self) -> str:
        base_dir = getattr(getattr(self.app, "config", None), "PATH_DIR_RACINE", os.getcwd())
        path = os.path.join(base_dir, "storage", "supervisor_center", "artifacts")
        os.makedirs(path, exist_ok=True)
        return path

    async def log_audit(
        self,
        action: str,
        *,
        actor: str | None = None,
        instance_id: str | None = None,
        status: str = "ok",
        ip_address: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        try:
            async with self.app.db.get_session() as session:
                row = SupervisorAuditLogModel(
                    id=gen_id_by_uuid4(prefix="saud_"),
                    actor=actor,
                    instance_id=instance_id,
                    action=action,
                    status=status,
                    ip_address=ip_address,
                    details_json=json.dumps(details or {}, ensure_ascii=False),
                    created_at=datetime.utcnow(),
                )
                session.add(row)
                await session.commit()
        except Exception:
            pass

    # ── Clusters (optionnels) ──

    async def list_clusters(self) -> list[dict[str, Any]]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorClusterModel).order_by(desc(SupervisorClusterModel.created_at)))
            rows = res.scalars().all()
            return [self._serialize_cluster(c) for c in rows]

    async def create_cluster(self, data: dict[str, Any], actor: str | None = None) -> tuple[dict[str, Any], int]:
        name = str(data.get("name") or "").strip()
        if not name:
            return {"success": False, "error": "Le nom du cluster est requis."}, 400
        raw_slug = str(data.get("slug") or name).strip().lower()
        slug = re.sub(r"[^a-z0-9_-]+", "-", raw_slug).strip("-") or gen_id_by_uuid4(prefix="cls-")

        async with self.app.db.get_session() as session:
            existing = await session.execute(select(SupervisorClusterModel).filter_by(slug=slug))
            if existing.scalar():
                return {"success": False, "error": f"Un cluster avec le slug '{slug}' existe déjà."}, 409

            cluster = SupervisorClusterModel(
                id=gen_id_by_uuid4(prefix="cls_"),
                name=name,
                slug=slug,
                description=data.get("description") or "",
                target_core_version=data.get("target_core_version"),
                target_core_artifact_id=data.get("target_core_artifact_id"),
                modules_schema_json=json.dumps(data.get("modules_schema") or [], ensure_ascii=False),
                languages_schema_json=json.dumps(data.get("languages_schema") or [], ensure_ascii=False),
                manifest_version=1,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            session.add(cluster)
            await session.commit()

        await self.log_audit("cluster.create", actor=actor, details={"cluster_id": cluster.id, "slug": slug})
        return {"success": True, "data": self._serialize_cluster(cluster)}, 201

    async def update_cluster_schema(
        self, cluster_id: str, data: dict[str, Any], actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorClusterModel).filter_by(id=cluster_id))
            cluster = res.scalar()
            if not cluster:
                return {"success": False, "error": "Cluster introuvable."}, 404

            if "name" in data and str(data["name"]).strip():
                cluster.name = str(data["name"]).strip()
            if "description" in data:
                cluster.description = data["description"] or ""
            if "target_core_version" in data:
                cluster.target_core_version = data["target_core_version"]
            if "target_core_artifact_id" in data:
                cluster.target_core_artifact_id = data["target_core_artifact_id"]
            if "modules_schema" in data:
                cluster.modules_schema_json = json.dumps(data["modules_schema"] or [], ensure_ascii=False)
            if "languages_schema" in data:
                cluster.languages_schema_json = json.dumps(data["languages_schema"] or [], ensure_ascii=False)
            if "cluster_sync" in data:
                cluster.cluster_sync_config_json = (
                    json.dumps(data["cluster_sync"], ensure_ascii=False) if data["cluster_sync"] else None
                )

            cluster.manifest_version = int(cluster.manifest_version or 0) + 1
            cluster.updated_at = datetime.utcnow()
            await session.commit()

        await self.log_audit(
            "cluster.schema_update",
            actor=actor,
            details={"cluster_id": cluster_id, "manifest_version": cluster.manifest_version},
        )
        return {"success": True, "data": self._serialize_cluster(cluster)}, 200

    # ── Enrollment OTP & Pairing ──

    async def create_enrollment_token(
        self,
        *,
        cluster_id: str | None = None,
        label: str | None = None,
        ttl_minutes: int = 15,
        actor: str | None = None,
    ) -> tuple[dict[str, Any], int]:
        ttl = max(1, min(60, int(ttl_minutes or 15)))
        sec = self.get_security()
        raw_token = sec.generate_otp_token()
        token_hash = sec.sha256_text(raw_token)
        expires_at = datetime.utcnow() + timedelta(minutes=ttl)

        async with self.app.db.get_session() as session:
            if cluster_id:
                c_res = await session.execute(select(SupervisorClusterModel).filter_by(id=cluster_id))
                if not c_res.scalar():
                    return {"success": False, "error": "Cluster cible introuvable."}, 404

            row = SupervisorEnrollmentTokenModel(
                id=gen_id_by_uuid4(prefix="sotp_"),
                cluster_id=cluster_id or None,
                label=(label or "").strip() or None,
                token_hash=token_hash,
                expires_at=expires_at,
                created_by=actor,
                created_at=datetime.utcnow(),
            )
            session.add(row)
            await session.commit()

        await self.log_audit(
            "enrollment_token.create",
            actor=actor,
            details={"token_id": row.id, "cluster_id": cluster_id, "ttl_minutes": ttl},
        )
        return {
            "success": True,
            "data": {
                "id": row.id,
                "token": raw_token,  # Affiché une seule fois à l'admin
                "cluster_id": cluster_id,
                "label": row.label,
                "expires_at": expires_at.isoformat() + "Z",
            },
        }, 201

    async def pair_instance(self, data: dict[str, Any], client_ip: str | None = None) -> tuple[dict[str, Any], int]:
        raw_token = str(data.get("enrollment_token") or data.get("token") or "").strip()
        name = str(data.get("name") or data.get("hostname") or "").strip()
        hostname = str(data.get("hostname") or "").strip()
        server_mode = str(data.get("server_mode") or "central").strip().lower()

        if server_mode != "central":
            await self.log_audit("instance.pair_rejected_mode", status="error", ip_address=client_ip, details={"server_mode": server_mode})
            return {
                "success": False,
                "error": "Seules les instances de type 'central' peuvent être enrôlées dans le Superviseur Central. Les serveurs locaux sont gérés par leur serveur central.",
            }, 400

        if not raw_token or not name:
            return {"success": False, "error": "Jeton d'enrôlement et nom d'instance requis."}, 400

        sec = self.get_security()
        token_hash = sec.sha256_text(raw_token)
        now = datetime.utcnow()

        async with self.app.db.get_session() as session:
            t_res = await session.execute(select(SupervisorEnrollmentTokenModel).filter_by(token_hash=token_hash))
            otp_row = t_res.scalar()
            if not otp_row:
                await self.log_audit("instance.pair_invalid_otp", status="error", ip_address=client_ip)
                return {"success": False, "error": "Jeton d'enrôlement invalide."}, 401
            if otp_row.used_at is not None:
                await self.log_audit("instance.pair_reused_otp", status="error", ip_address=client_ip, details={"token_id": otp_row.id})
                return {"success": False, "error": "Ce jeton d'enrôlement a déjà été utilisé."}, 401
            if otp_row.expires_at < now:
                await self.log_audit("instance.pair_expired_otp", status="error", ip_address=client_ip, details={"token_id": otp_row.id})
                return {"success": False, "error": "Ce jeton d'enrôlement a expiré."}, 401

            instance_id = gen_id_by_uuid4(prefix="inst_")
            api_key = sec.generate_api_key()
            shared_secret = sec.generate_shared_secret()

            inst = SupervisorInstanceModel(
                id=instance_id,
                cluster_id=otp_row.cluster_id,
                name=name,
                hostname=hostname or name,
                ip_address=client_ip,
                api_key_hash=sec.sha256_text(api_key),
                secret_encrypted=sec.encrypt_secret(shared_secret),
                status="active",
                server_mode="central",
                boot_id=data.get("boot_id"),
                boot_ts=str(data.get("boot_ts") or ""),
                core_version=data.get("core_version"),
                is_docker=bool(data.get("is_docker", False)),
                inventory_json=json.dumps(data.get("inventory") or {}, ensure_ascii=False),
                manifest_version=1,
                synced_manifest_version=0,
                last_heartbeat_at=now,
                last_sync_status="paired",
                created_at=now,
                updated_at=now,
            )
            otp_row.used_at = now
            otp_row.used_by_instance_id = instance_id
            session.add(inst)
            await session.commit()

        await self.log_audit(
            "instance.paired",
            instance_id=instance_id,
            ip_address=client_ip,
            details={"name": name, "cluster_id": otp_row.cluster_id},
        )
        return {
            "success": True,
            "data": {
                "instance_id": instance_id,
                "api_key": api_key,
                "shared_secret": shared_secret,
                "cluster_id": otp_row.cluster_id,
            },
        }, 201

    # ── Authentification stricte Agent (API key + HMAC-SHA256 + Anti-Replay) ──

    async def authenticate_agent_request(
        self,
        *,
        instance_id: str,
        api_key: str,
        method: str,
        path: str,
        timestamp: str,
        nonce: str,
        signature: str,
        body_bytes: bytes,
        client_ip: str | None = None,
    ) -> tuple[SupervisorInstanceModel | None, str, int]:
        if not instance_id or not api_key:
            return None, "En-têtes d'authentification superviseur manquants.", 401

        sec = self.get_security()
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id))
            inst = res.scalar()
            if not inst:
                return None, "Instance inconnue.", 401
            if inst.status != "active":
                await self.log_audit(
                    "agent.auth_blocked_status",
                    instance_id=instance_id,
                    status="error",
                    ip_address=client_ip,
                    details={"instance_status": inst.status},
                )
                return None, f"Instance '{inst.status}' (accès révoqué ou suspendu).", 403

            expected_api_hash = inst.api_key_hash or ""
            provided_api_hash = sec.sha256_text(api_key)
            if not hmac.compare_digest(expected_api_hash, provided_api_hash):
                await self.log_audit("agent.auth_bad_key", instance_id=instance_id, status="error", ip_address=client_ip)
                return None, "Clé API invalide.", 401

            shared_secret = sec.decrypt_secret(inst.secret_encrypted)
            if not shared_secret:
                return None, "Secret d'instance corrompu côté serveur.", 500

            ok, msg = sec.verify_request_signature(
                shared_secret=shared_secret,
                method=method,
                path=path,
                timestamp=timestamp,
                nonce=nonce,
                signature=signature,
                body_bytes=body_bytes,
            )
            if not ok:
                await self.log_audit(
                    "agent.auth_bad_hmac",
                    instance_id=instance_id,
                    status="error",
                    ip_address=client_ip,
                    details={"reason": msg},
                )
                return None, msg, 401

            return inst, "ok", 200

    # ── Heartbeat, Manifeste signé & Rapport d'exécution ──

    async def process_heartbeat(
        self, instance_id: str, payload: dict[str, Any], client_ip: str | None = None
    ) -> tuple[dict[str, Any], int]:
        now = datetime.utcnow()
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id))
            inst = res.scalar()
            if not inst:
                return {"success": False, "error": "Instance introuvable."}, 404

            inst.last_heartbeat_at = now
            if client_ip:
                inst.ip_address = client_ip
            if payload.get("hostname"):
                inst.hostname = str(payload["hostname"])[:255]
            if payload.get("boot_id"):
                inst.boot_id = str(payload["boot_id"])[:128]
            if payload.get("boot_ts") is not None:
                inst.boot_ts = str(payload["boot_ts"])[:32]
            if payload.get("core_version"):
                inst.core_version = str(payload["core_version"])[:64]
            if "is_docker" in payload:
                inst.is_docker = bool(payload["is_docker"])
            if isinstance(payload.get("inventory"), dict):
                inst.inventory_json = json.dumps(payload["inventory"], ensure_ascii=False)
            inst.updated_at = now

            effective_version = int(inst.manifest_version or 1)
            if inst.cluster_id:
                c_res = await session.execute(select(SupervisorClusterModel).filter_by(id=inst.cluster_id))
                cluster = c_res.scalar()
                if cluster:
                    effective_version = int(cluster.manifest_version or 1)

            command = inst.pending_command
            if command:
                inst.pending_command = None

            await session.commit()

            # Vérifier si un déploiement rolling en attente attendait ce nouveau boot_ts
            await self._advance_rolling_deployments_if_booted(instance_id, inst.boot_ts)

        return {
            "success": True,
            "data": {
                "instance_id": instance_id,
                "manifest_version": effective_version,
                "needs_sync": effective_version != int(inst.synced_manifest_version or 0),
                "command": command,
            },
        }, 200

    async def build_signed_manifest(self, instance_id: str) -> tuple[dict[str, Any], int]:
        sec = self.get_security()
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id))
            inst = res.scalar()
            if not inst:
                return {"success": False, "error": "Instance introuvable."}, 404

            shared_secret = sec.decrypt_secret(inst.secret_encrypted)
            if not shared_secret:
                return {"success": False, "error": "Impossible de signer le manifeste."}, 500

            target_core_version = inst.target_core_version
            target_core_artifact_id = inst.target_core_artifact_id
            modules_schema = json.loads(inst.modules_schema_json or "[]") if inst.modules_schema_json else []
            languages_schema = json.loads(inst.languages_schema_json or "[]") if inst.languages_schema_json else []
            cluster_sync_config = None
            manifest_version = int(inst.manifest_version or 1)

            if inst.cluster_id:
                c_res = await session.execute(select(SupervisorClusterModel).filter_by(id=inst.cluster_id))
                cluster = c_res.scalar()
                if cluster:
                    target_core_version = cluster.target_core_version
                    target_core_artifact_id = cluster.target_core_artifact_id
                    modules_schema = json.loads(cluster.modules_schema_json or "[]")
                    languages_schema = json.loads(cluster.languages_schema_json or "[]")
                    if getattr(cluster, "cluster_sync_config_json", None):
                        try:
                            cluster_sync_config = json.loads(cluster.cluster_sync_config_json)
                        except Exception:
                            cluster_sync_config = None
                    manifest_version = int(cluster.manifest_version or 1)

            # Enrichir les entrées avec les sha256 des artefacts existants
            art_res = await session.execute(select(SupervisorArtifactModel))
            artifacts_by_id = {a.id: a for a in art_res.scalars().all()}

            core_section = None
            if target_core_artifact_id and target_core_artifact_id in artifacts_by_id:
                art = artifacts_by_id[target_core_artifact_id]
                core_section = {
                    "version": target_core_version or art.version,
                    "artifact_id": art.id,
                    "sha256": art.sha256,
                    "filename": art.filename,
                }

            enriched_modules = []
            for item in modules_schema:
                entry = dict(item)
                art_id = entry.get("artifact_id")
                if art_id and art_id in artifacts_by_id:
                    art = artifacts_by_id[art_id]
                    entry["sha256"] = art.sha256
                    entry["filename"] = art.filename
                    entry.setdefault("version", art.version)
                enriched_modules.append(entry)

            enriched_langs = []
            for item in languages_schema:
                entry = dict(item)
                art_id = entry.get("artifact_id")
                if art_id and art_id in artifacts_by_id:
                    art = artifacts_by_id[art_id]
                    entry["sha256"] = art.sha256
                    entry["filename"] = art.filename
                enriched_langs.append(entry)

            manifest_payload = {
                "instance_id": instance_id,
                "cluster_id": inst.cluster_id,
                "manifest_version": manifest_version,
                "core": core_section,
                "modules": enriched_modules,
                "languages": enriched_langs,
                "cluster_sync": cluster_sync_config,
            }
            signature = sec.sign_manifest(shared_secret, manifest_payload)

        return {"success": True, "manifest": manifest_payload, "signature": signature}, 200

    async def process_agent_report(self, instance_id: str, payload: dict[str, Any]) -> tuple[dict[str, Any], int]:
        status = str(payload.get("status") or "ok").lower()
        manifest_version = payload.get("manifest_version")
        error_msg = payload.get("error")

        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id))
            inst = res.scalar()
            if not inst:
                return {"success": False, "error": "Instance introuvable."}, 404

            inst.last_sync_status = status
            inst.last_error = str(error_msg) if error_msg else None
            if status == "ok" and manifest_version is not None:
                inst.synced_manifest_version = int(manifest_version)
            inst.updated_at = datetime.utcnow()
            await session.commit()

        await self.log_audit(
            "instance.sync_report",
            instance_id=instance_id,
            status=status,
            details={"manifest_version": manifest_version, "error": error_msg, "actions": payload.get("actions", [])},
        )

        if status == "error":
            await self._trigger_circuit_breaker(instance_id, str(error_msg or "Échec de synchronisation"))

        return {"success": True}, 200

    # ── Artefacts sécurisés (anti-Zip-Slip + SHA-256) ──

    async def list_artifacts(self) -> list[dict[str, Any]]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorArtifactModel).order_by(desc(SupervisorArtifactModel.created_at)))
            return [self._serialize_artifact(a) for a in res.scalars().all()]

    async def save_artifact_from_upload(
        self,
        file_storage: Any,
        *,
        kind: str,
        name: str | None = None,
        version: str | None = None,
        actor: str | None = None,
    ) -> tuple[dict[str, Any], int]:
        if kind not in ("module", "core", "language"):
            return {"success": False, "error": "Type d'artefact invalide (module, core ou language)."}, 400
        if not file_storage or not getattr(file_storage, "filename", ""):
            return {"success": False, "error": "Archive ZIP requise."}, 400

        safe_name = secure_filename(file_storage.filename)
        if not safe_name.lower().endswith(".zip"):
            return {"success": False, "error": "Seules les archives .zip sont autorisées."}, 400

        artifact_id = gen_id_by_uuid4(prefix="art_")
        dest_path = os.path.join(self._artifacts_dir(), f"{artifact_id}_{safe_name}")
        await file_storage.save(dest_path)

        sec = self.get_security()
        valid, err, meta = sec.validate_zip_archive(dest_path)
        if not valid:
            try:
                os.remove(dest_path)
            except OSError:
                pass
            await self.log_audit("artifact.rejected", actor=actor, status="error", details={"filename": safe_name, "reason": err})
            return {"success": False, "error": err}, 400

        infos = meta.get("infos") or {}
        resolved_name = (name or infos.get("name") or safe_name.replace(".zip", "")).strip()
        resolved_version = (version or infos.get("version") or "1.0.0").strip()

        async with self.app.db.get_session() as session:
            row = SupervisorArtifactModel(
                id=artifact_id,
                kind=kind,
                name=resolved_name,
                version=resolved_version,
                sha256=meta["sha256"],
                size_bytes=meta["size_bytes"],
                filename=safe_name,
                storage_path=dest_path,
                metadata_json=json.dumps(infos, ensure_ascii=False),
                created_by=actor,
                created_at=datetime.utcnow(),
            )
            session.add(row)
            await session.commit()

        await self.log_audit(
            "artifact.upload",
            actor=actor,
            details={"artifact_id": artifact_id, "kind": kind, "name": resolved_name, "version": resolved_version, "sha256": meta["sha256"]},
        )
        return {"success": True, "data": self._serialize_artifact(row)}, 201

    async def get_artifact(self, artifact_id: str) -> SupervisorArtifactModel | None:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorArtifactModel).filter_by(id=artifact_id))
            return res.scalar()

    # ── Gestion Admin des instances & Rolling Updates ──

    async def list_instances(self) -> list[dict[str, Any]]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).order_by(desc(SupervisorInstanceModel.created_at)))
            return [self._serialize_instance(i) for i in res.scalars().all()]

    async def update_instance_status(
        self, instance_id: str, new_status: str, actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        if new_status not in ("active", "suspended", "revoked"):
            return {"success": False, "error": "Statut invalide."}, 400
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id))
            inst = res.scalar()
            if not inst:
                return {"success": False, "error": "Instance introuvable."}, 404
            inst.status = new_status
            inst.updated_at = datetime.utcnow()
            await session.commit()

        await self.log_audit(f"instance.{new_status}", actor=actor, instance_id=instance_id)
        return {"success": True, "data": self._serialize_instance(inst)}, 200

    async def update_instance_schema(
        self, instance_id: str, data: dict[str, Any], actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id))
            inst = res.scalar()
            if not inst:
                return {"success": False, "error": "Instance introuvable."}, 404

            if "cluster_id" in data:
                inst.cluster_id = data["cluster_id"] or None
            if "target_core_version" in data:
                inst.target_core_version = data["target_core_version"]
            if "target_core_artifact_id" in data:
                inst.target_core_artifact_id = data["target_core_artifact_id"]
            if "modules_schema" in data:
                inst.modules_schema_json = json.dumps(data["modules_schema"] or [], ensure_ascii=False)
            if "languages_schema" in data:
                inst.languages_schema_json = json.dumps(data["languages_schema"] or [], ensure_ascii=False)

            inst.manifest_version = int(inst.manifest_version or 0) + 1
            inst.updated_at = datetime.utcnow()
            await session.commit()

        await self.log_audit("instance.schema_update", actor=actor, instance_id=instance_id, details={"manifest_version": inst.manifest_version})
        return {"success": True, "data": self._serialize_instance(inst)}, 200

    async def queue_instance_command(
        self, instance_id: str, command: str, actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        if command not in ("sync", "restart", "soft_reload"):
            return {"success": False, "error": "Commande invalide (sync, restart ou soft_reload)."}, 400
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id))
            inst = res.scalar()
            if not inst:
                return {"success": False, "error": "Instance introuvable."}, 404
            if inst.status != "active":
                return {"success": False, "error": f"Impossible d'envoyer une commande à une instance '{inst.status}'."}, 400
            inst.pending_command = command
            inst.updated_at = datetime.utcnow()
            await session.commit()

        await self.log_audit(f"instance.command.{command}", actor=actor, instance_id=instance_id)
        return {"success": True, "message": f"Commande '{command}' mise en file pour {inst.name}."}, 200

    async def start_rolling_deployment(
        self, *, cluster_id: str | None = None, instance_id: str | None = None, actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        async with self.app.db.get_session() as session:
            if cluster_id:
                inst_res = await session.execute(
                    select(SupervisorInstanceModel).filter_by(cluster_id=cluster_id, status="active")
                )
                targets = list(inst_res.scalars().all())
                c_res = await session.execute(select(SupervisorClusterModel).filter_by(id=cluster_id))
                cluster = c_res.scalar()
                manifest_version = int(cluster.manifest_version) if cluster else 1
            elif instance_id:
                inst_res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id, status="active"))
                inst = inst_res.scalar()
                targets = [inst] if inst else []
                manifest_version = int(inst.manifest_version) if inst else 1
            else:
                return {"success": False, "error": "cluster_id ou instance_id requis."}, 400

            if not targets:
                return {"success": False, "error": "Aucune instance active trouvée pour ce déploiement."}, 400

            dep = SupervisorDeploymentModel(
                id=gen_id_by_uuid4(prefix="sdep_"),
                cluster_id=cluster_id,
                target_instance_id=instance_id,
                manifest_version=manifest_version,
                strategy="rolling",
                status="running",
                circuit_breaker_triggered=False,
                created_by=actor,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            session.add(dep)

            for idx, inst in enumerate(targets):
                step = SupervisorDeploymentStepModel(
                    id=gen_id_by_uuid4(prefix="sstp_"),
                    deployment_id=dep.id,
                    instance_id=inst.id,
                    step_order=idx,
                    previous_boot_ts=inst.boot_ts,
                    status="dispatched" if idx == 0 else "pending",
                    started_at=datetime.utcnow() if idx == 0 else None,
                )
                session.add(step)
                if idx == 0:
                    inst.pending_command = "sync"

            await session.commit()

        await self.log_audit(
            "deployment.start",
            actor=actor,
            details={"deployment_id": dep.id, "cluster_id": cluster_id, "instances_count": len(targets)},
        )
        return {"success": True, "data": {"id": dep.id, "status": dep.status, "targets": len(targets)}}, 201

    async def _advance_rolling_deployments_if_booted(self, instance_id: str, current_boot_ts: str | None) -> None:
        async with self.app.db.get_session() as session:
            step_res = await session.execute(
                select(SupervisorDeploymentStepModel).filter_by(instance_id=instance_id, status="dispatched")
            )
            steps = step_res.scalars().all()
            for step in steps:
                prev_ts = int(step.previous_boot_ts) if (step.previous_boot_ts or "").isdigit() else 0
                curr_ts = int(current_boot_ts) if (current_boot_ts or "").isdigit() else 0
                if curr_ts > prev_ts:
                    step.status = "succeeded"
                    step.new_boot_ts = str(curr_ts)
                    step.finished_at = datetime.utcnow()

                    # Déclencher la prochaine étape du même déploiement
                    next_res = await session.execute(
                        select(SupervisorDeploymentStepModel)
                        .filter_by(deployment_id=step.deployment_id, status="pending")
                        .order_by(SupervisorDeploymentStepModel.step_order)
                    )
                    next_step = next_res.scalars().first()
                    if next_step:
                        next_step.status = "dispatched"
                        next_step.started_at = datetime.utcnow()
                        inst_res = await session.execute(select(SupervisorInstanceModel).filter_by(id=next_step.instance_id))
                        next_inst = inst_res.scalar()
                        if next_inst:
                            next_inst.pending_command = "sync"
                    else:
                        dep_res = await session.execute(select(SupervisorDeploymentModel).filter_by(id=step.deployment_id))
                        dep = dep_res.scalar()
                        if dep:
                            dep.status = "completed"
                            dep.updated_at = datetime.utcnow()
            await session.commit()

    async def _trigger_circuit_breaker(self, instance_id: str, error_msg: str) -> None:
        async with self.app.db.get_session() as session:
            step_res = await session.execute(
                select(SupervisorDeploymentStepModel).filter_by(instance_id=instance_id, status="dispatched")
            )
            steps = step_res.scalars().all()
            for step in steps:
                step.status = "failed"
                step.error_message = error_msg
                step.finished_at = datetime.utcnow()

                dep_res = await session.execute(select(SupervisorDeploymentModel).filter_by(id=step.deployment_id))
                dep = dep_res.scalar()
                if dep:
                    dep.status = "halted"
                    dep.circuit_breaker_triggered = True
                    dep.summary = f"Circuit breaker déclenché sur {instance_id} : {error_msg}"
                    dep.updated_at = datetime.utcnow()

                rem_res = await session.execute(
                    select(SupervisorDeploymentStepModel).filter_by(deployment_id=step.deployment_id, status="pending")
                )
                for rem in rem_res.scalars().all():
                    rem.status = "skipped"
            await session.commit()

    async def list_deployments(self) -> list[dict[str, Any]]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorDeploymentModel).order_by(desc(SupervisorDeploymentModel.created_at)))
            deps = res.scalars().all()
            out = []
            for d in deps[:30]:
                s_res = await session.execute(
                    select(SupervisorDeploymentStepModel)
                    .filter_by(deployment_id=d.id)
                    .order_by(SupervisorDeploymentStepModel.step_order)
                )
                steps = [
                    {
                        "id": s.id,
                        "instance_id": s.instance_id,
                        "step_order": s.step_order,
                        "status": s.status,
                        "error_message": s.error_message,
                        "previous_boot_ts": s.previous_boot_ts,
                        "new_boot_ts": s.new_boot_ts,
                    }
                    for s in s_res.scalars().all()
                ]
                out.append({
                    "id": d.id,
                    "cluster_id": d.cluster_id,
                    "target_instance_id": d.target_instance_id,
                    "manifest_version": d.manifest_version,
                    "strategy": d.strategy,
                    "status": d.status,
                    "circuit_breaker_triggered": bool(d.circuit_breaker_triggered),
                    "summary": d.summary,
                    "created_by": d.created_by,
                    "created_at": d.created_at.isoformat() if d.created_at else None,
                    "steps": steps,
                })
            return out

    async def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        async with self.app.db.get_session() as session:
            res = await session.execute(
                select(SupervisorAuditLogModel).order_by(desc(SupervisorAuditLogModel.created_at)).limit(limit)
            )
            return [
                {
                    "id": r.id,
                    "actor": r.actor,
                    "instance_id": r.instance_id,
                    "action": r.action,
                    "status": r.status,
                    "ip_address": r.ip_address,
                    "details": json.loads(r.details_json or "{}"),
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
                for r in res.scalars().all()
            ]

    # ── Serializers ──

    @staticmethod
    def _serialize_cluster(c: SupervisorClusterModel) -> dict[str, Any]:
        return {
            "id": c.id,
            "name": c.name,
            "slug": c.slug,
            "description": c.description or "",
            "target_core_version": c.target_core_version,
            "target_core_artifact_id": c.target_core_artifact_id,
            "modules_schema": json.loads(c.modules_schema_json or "[]"),
            "languages_schema": json.loads(c.languages_schema_json or "[]"),
            "cluster_sync": json.loads(c.cluster_sync_config_json) if getattr(c, "cluster_sync_config_json", None) else None,
            "manifest_version": c.manifest_version,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "updated_at": c.updated_at.isoformat() if c.updated_at else None,
        }

    @staticmethod
    def _serialize_instance(i: SupervisorInstanceModel) -> dict[str, Any]:
        online = False
        if i.last_heartbeat_at:
            online = (datetime.utcnow() - i.last_heartbeat_at).total_seconds() < 60
        return {
            "id": i.id,
            "cluster_id": i.cluster_id,
            "name": i.name,
            "hostname": i.hostname,
            "ip_address": i.ip_address,
            "status": i.status,
            "online": online,
            "server_mode": i.server_mode,
            "boot_id": i.boot_id,
            "boot_ts": i.boot_ts,
            "core_version": i.core_version,
            "is_docker": bool(i.is_docker),
            "inventory": json.loads(i.inventory_json or "{}"),
            "manifest_version": i.manifest_version,
            "synced_manifest_version": i.synced_manifest_version,
            "pending_command": i.pending_command,
            "last_heartbeat_at": i.last_heartbeat_at.isoformat() if i.last_heartbeat_at else None,
            "last_sync_status": i.last_sync_status,
            "last_error": i.last_error,
        }

    @staticmethod
    def _serialize_artifact(a: SupervisorArtifactModel) -> dict[str, Any]:
        return {
            "id": a.id,
            "kind": a.kind,
            "name": a.name,
            "version": a.version,
            "sha256": a.sha256,
            "size_bytes": a.size_bytes,
            "filename": a.filename,
            "metadata": json.loads(a.metadata_json or "{}"),
            "created_by": a.created_by,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
