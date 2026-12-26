"""Gestion des clusters, jetons d'enrôlement, pairage, auth agent, heartbeats et manifestes."""

from __future__ import annotations

from .common import *  # noqa: F401,F403


class SupervisorClustersAgentsMixin:
    """Gestion des clusters, jetons d'enrôlement, pairage, auth agent, heartbeats et manifestes."""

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

