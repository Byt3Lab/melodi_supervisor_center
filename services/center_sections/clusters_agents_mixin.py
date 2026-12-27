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

            config_profile_id = data.get("config_profile_id") or None
            if config_profile_id:
                p_res = await session.execute(select(SupervisorConfigProfileModel).filter_by(id=config_profile_id))
                if not p_res.scalar():
                    return {"success": False, "error": "Profil de configuration introuvable."}, 404

            cluster = SupervisorClusterModel(
                id=gen_id_by_uuid4(prefix="cls_"),
                name=name,
                slug=slug,
                description=data.get("description") or "",
                role=(str(data.get("role") or "").strip().lower()[:64] or None),
                config_profile_id=config_profile_id,
                auto_approve_enrollment=bool(data.get("auto_approve_enrollment", True)),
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
            if "role" in data:
                cluster.role = (str(data["role"] or "").strip().lower()[:64] or None)
            if "config_profile_id" in data:
                new_pid = data["config_profile_id"] or None
                if new_pid:
                    p_res = await session.execute(select(SupervisorConfigProfileModel).filter_by(id=new_pid))
                    if not p_res.scalar():
                        return {"success": False, "error": "Profil de configuration introuvable."}, 404
                cluster.config_profile_id = new_pid
            if "auto_approve_enrollment" in data and data["auto_approve_enrollment"] is not None:
                cluster.auto_approve_enrollment = bool(data["auto_approve_enrollment"])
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
        max_uses: int | None = 1,
        actor: str | None = None,
    ) -> tuple[dict[str, Any], int]:
        # Autorise jusqu'à 30 jours (43200 min) pour les jetons d'auto-enrôlement de flotte
        ttl = max(1, min(43200, int(ttl_minutes or 15)))
        resolved_max_uses: int | None
        if max_uses is None or int(max_uses) <= 0:
            resolved_max_uses = None  # illimité
        else:
            resolved_max_uses = max(1, min(10000, int(max_uses)))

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
                max_uses=resolved_max_uses,
                uses_count=0,
                expires_at=expires_at,
                created_by=actor,
                created_at=datetime.utcnow(),
            )
            session.add(row)
            await session.commit()

        await self.log_audit(
            "enrollment_token.create",
            actor=actor,
            details={"token_id": row.id, "cluster_id": cluster_id, "ttl_minutes": ttl, "max_uses": resolved_max_uses},
        )
        return {
            "success": True,
            "data": {
                "id": row.id,
                "token": raw_token,  # Affiché une seule fois à l'admin
                "cluster_id": cluster_id,
                "label": row.label,
                "max_uses": resolved_max_uses,
                "uses_count": 0,
                "expires_at": expires_at.isoformat() + "Z",
            },
        }, 201

    async def list_enrollment_tokens(self) -> list[dict[str, Any]]:
        now = datetime.utcnow()
        async with self.app.db.get_session() as session:
            res = await session.execute(
                select(SupervisorEnrollmentTokenModel).order_by(desc(SupervisorEnrollmentTokenModel.created_at)).limit(100)
            )
            rows = res.scalars().all()
            out = []
            for t in rows:
                exhausted = t.max_uses is not None and int(t.uses_count or 0) >= int(t.max_uses)
                expired = bool(t.expires_at and t.expires_at < now)
                revoked = t.revoked_at is not None
                out.append({
                    "id": t.id,
                    "cluster_id": t.cluster_id,
                    "label": t.label,
                    "max_uses": t.max_uses,
                    "uses_count": int(t.uses_count or 0),
                    "active": not (exhausted or expired or revoked),
                    "expired": expired,
                    "revoked": revoked,
                    "expires_at": t.expires_at.isoformat() + "Z" if t.expires_at else None,
                    "created_by": t.created_by,
                    "created_at": t.created_at.isoformat() + "Z" if t.created_at else None,
                })
            return out

    async def revoke_enrollment_token(self, token_id: str, actor: str | None = None) -> tuple[dict[str, Any], int]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorEnrollmentTokenModel).filter_by(id=token_id))
            row = res.scalar()
            if not row:
                return {"success": False, "error": "Jeton d'enrôlement introuvable."}, 404
            row.revoked_at = datetime.utcnow()
            await session.commit()
        await self.log_audit("enrollment_token.revoke", actor=actor, details={"token_id": token_id})
        return {"success": True, "message": "Jeton révoqué."}, 200

    async def pair_instance(self, data: dict[str, Any], client_ip: str | None = None) -> tuple[dict[str, Any], int]:
        raw_token = str(data.get("enrollment_token") or data.get("token") or "").strip()
        name = str(data.get("name") or data.get("hostname") or "").strip()
        hostname = str(data.get("hostname") or "").strip()
        node_fingerprint = str(data.get("node_fingerprint") or "").strip()[:128] or None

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
            if otp_row.revoked_at is not None:
                await self.log_audit("instance.pair_revoked_otp", status="error", ip_address=client_ip, details={"token_id": otp_row.id})
                return {"success": False, "error": "Ce jeton d'enrôlement a été révoqué."}, 401
            if otp_row.expires_at < now:
                await self.log_audit("instance.pair_expired_otp", status="error", ip_address=client_ip, details={"token_id": otp_row.id})
                return {"success": False, "error": "Ce jeton d'enrôlement a expiré."}, 401
            if otp_row.max_uses is not None and int(otp_row.uses_count or 0) >= int(otp_row.max_uses):
                await self.log_audit("instance.pair_reused_otp", status="error", ip_address=client_ip, details={"token_id": otp_row.id})
                return {"success": False, "error": "Ce jeton d'enrôlement a atteint son nombre maximal d'utilisations."}, 401

            auto_approve = True
            if otp_row.cluster_id:
                c_res = await session.execute(select(SupervisorClusterModel).filter_by(id=otp_row.cluster_id))
                cluster = c_res.scalar()
                if cluster is not None and cluster.auto_approve_enrollment is False:
                    auto_approve = False

            api_key = sec.generate_api_key()
            shared_secret = sec.generate_shared_secret()
            telemetry = data.get("telemetry") if isinstance(data.get("telemetry"), dict) else {}

            # Idempotence par node_fingerprint : ré-enrôle proprement sans créer de doublon
            existing_inst = None
            if node_fingerprint:
                e_res = await session.execute(
                    select(SupervisorInstanceModel).filter_by(
                        node_fingerprint=node_fingerprint,
                        cluster_id=otp_row.cluster_id,
                    )
                )
                cand = e_res.scalar()
                if cand and cand.status != "revoked":
                    existing_inst = cand

            if existing_inst is not None:
                inst = existing_inst
                instance_id = inst.id
                inst.name = name
                inst.hostname = hostname or name
                inst.ip_address = client_ip or telemetry.get("local_ip") or inst.ip_address
                inst.api_key_hash = sec.sha256_text(api_key)
                inst.secret_encrypted = sec.encrypt_secret(shared_secret)
                inst.boot_id = data.get("boot_id")
                inst.boot_ts = str(data.get("boot_ts") or "")
                inst.core_version = data.get("core_version")
                inst.is_docker = bool(data.get("is_docker", False))
                inst.inventory_json = json.dumps(data.get("inventory") or {}, ensure_ascii=False)
                inst.last_heartbeat_at = now
                inst.updated_at = now
                self._apply_telemetry_to_instance(inst, telemetry)
            else:
                instance_id = gen_id_by_uuid4(prefix="inst_")
                initial_status = "active" if auto_approve else "pending_approval"
                inst = SupervisorInstanceModel(
                    id=instance_id,
                    cluster_id=otp_row.cluster_id,
                    name=name,
                    hostname=hostname or name,
                    ip_address=client_ip or telemetry.get("local_ip"),
                    node_fingerprint=node_fingerprint,
                    api_key_hash=sec.sha256_text(api_key),
                    secret_encrypted=sec.encrypt_secret(shared_secret),
                    status=initial_status,
                    server_mode="central",
                    boot_id=data.get("boot_id"),
                    boot_ts=str(data.get("boot_ts") or ""),
                    core_version=data.get("core_version"),
                    is_docker=bool(data.get("is_docker", False)),
                    inventory_json=json.dumps(data.get("inventory") or {}, ensure_ascii=False),
                    manifest_version=1,
                    synced_manifest_version=0,
                    last_heartbeat_at=now,
                    last_sync_status="pending_approval" if initial_status == "pending_approval" else "paired",
                    created_at=now,
                    updated_at=now,
                )
                self._apply_telemetry_to_instance(inst, telemetry)
                session.add(inst)

            otp_row.uses_count = int(otp_row.uses_count or 0) + 1
            otp_row.used_at = now
            otp_row.used_by_instance_id = instance_id
            await session.commit()

        await self.log_audit(
            "instance.paired",
            instance_id=instance_id,
            ip_address=client_ip,
            details={"name": name, "cluster_id": otp_row.cluster_id, "status": inst.status},
        )
        return {
            "success": True,
            "data": {
                "instance_id": instance_id,
                "api_key": api_key,
                "shared_secret": shared_secret,
                "cluster_id": otp_row.cluster_id,
                "status": inst.status,
            },
        }, 201

    @staticmethod
    def _apply_telemetry_to_instance(inst: SupervisorInstanceModel, telemetry: dict[str, Any] | None) -> None:
        if not isinstance(telemetry, dict) or not telemetry:
            return
        if telemetry.get("master_pid") is not None:
            try:
                inst.master_pid = int(telemetry["master_pid"])
            except (ValueError, TypeError):
                pass
        if telemetry.get("process_count") is not None:
            try:
                inst.process_count = int(telemetry["process_count"])
            except (ValueError, TypeError):
                pass
        if telemetry.get("memory_used_mb") is not None:
            try:
                inst.memory_used_mb = int(round(float(telemetry["memory_used_mb"])))
            except (ValueError, TypeError):
                pass
        if telemetry.get("host_memory_total_mb") is not None:
            try:
                inst.memory_total_mb = int(round(float(telemetry["host_memory_total_mb"])))
            except (ValueError, TypeError):
                pass
        if telemetry.get("cpu_percent") is not None:
            try:
                inst.cpu_percent = round(float(telemetry["cpu_percent"]), 2)
            except (ValueError, TypeError):
                pass
        inst.telemetry_json = json.dumps(telemetry, ensure_ascii=False)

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
        allow_pending: bool = False,
    ) -> tuple[SupervisorInstanceModel | None, str, int]:
        if not instance_id or not api_key:
            return None, "En-têtes d'authentification superviseur manquants.", 401

        sec = self.get_security()
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).filter_by(id=instance_id))
            inst = res.scalar()
            if not inst:
                return None, "Instance inconnue.", 401
            allowed_statuses = ("active", "pending_approval") if allow_pending else ("active",)
            if inst.status not in allowed_statuses:
                await self.log_audit(
                    "agent.auth_blocked_status",
                    instance_id=instance_id,
                    status="error",
                    ip_address=client_ip,
                    details={"instance_status": inst.status},
                )
                return None, f"Instance '{inst.status}' (accès non autorisé ou en attente d'approbation).", 403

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
            if isinstance(payload.get("telemetry"), dict):
                self._apply_telemetry_to_instance(inst, payload["telemetry"])
                if not client_ip and payload["telemetry"].get("local_ip"):
                    inst.ip_address = str(payload["telemetry"]["local_ip"])[:64]
            inst.updated_at = now

            effective_version = int(inst.manifest_version or 1)
            heartbeat_interval_sec = 15
            auto_sync = True
            if inst.cluster_id:
                c_res = await session.execute(select(SupervisorClusterModel).filter_by(id=inst.cluster_id))
                cluster = c_res.scalar()
                if cluster:
                    effective_version = int(cluster.manifest_version or 1)
                    if cluster.config_profile_id:
                        p_res = await session.execute(
                            select(SupervisorConfigProfileModel).filter_by(id=cluster.config_profile_id)
                        )
                        profile = p_res.scalar()
                        if profile:
                            try:
                                sup_cfg = json.loads(profile.supervisor_config_json or "{}")
                            except Exception:
                                sup_cfg = {}
                            if sup_cfg.get("heartbeat_interval_sec"):
                                heartbeat_interval_sec = max(5, min(300, int(sup_cfg["heartbeat_interval_sec"])))
                            if "auto_sync" in sup_cfg:
                                auto_sync = bool(sup_cfg["auto_sync"])

            if inst.status == "pending_approval":
                await session.commit()
                return {
                    "success": True,
                    "data": {
                        "instance_id": instance_id,
                        "status": "pending_approval",
                        "pending_approval": True,
                        "manifest_version": effective_version,
                        "needs_sync": False,
                        "command": None,
                        "heartbeat_interval_sec": heartbeat_interval_sec,
                    },
                }, 200

            command = inst.pending_command
            if command:
                inst.pending_command = None

            await session.commit()

            # Vérifier si un déploiement rolling en attente attendait ce nouveau boot_ts
            await self._advance_rolling_deployments_if_booted(instance_id, inst.boot_ts)

        needs_sync = auto_sync and (effective_version != int(inst.synced_manifest_version or 0))
        return {
            "success": True,
            "data": {
                "instance_id": instance_id,
                "status": inst.status,
                "pending_approval": False,
                "manifest_version": effective_version,
                "needs_sync": needs_sync,
                "command": command,
                "heartbeat_interval_sec": heartbeat_interval_sec,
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
            group_config = None
            manifest_version = int(inst.manifest_version or 1)

            if inst.cluster_id:
                c_res = await session.execute(select(SupervisorClusterModel).filter_by(id=inst.cluster_id))
                cluster = c_res.scalar()
                if cluster:
                    target_core_version = cluster.target_core_version
                    target_core_artifact_id = cluster.target_core_artifact_id
                    cluster_modules = json.loads(cluster.modules_schema_json or "[]")
                    languages_schema = json.loads(cluster.languages_schema_json or "[]")
                    if getattr(cluster, "cluster_sync_config_json", None):
                        try:
                            cluster_sync_config = json.loads(cluster.cluster_sync_config_json)
                        except Exception:
                            cluster_sync_config = None
                    manifest_version = int(cluster.manifest_version or 1)

                    # Résolution du profil de configuration de groupe (Option A)
                    if getattr(cluster, "config_profile_id", None):
                        p_res = await session.execute(
                            select(SupervisorConfigProfileModel).filter_by(id=cluster.config_profile_id)
                        )
                        profile = p_res.scalar()
                        if profile:
                            prof_data = self._serialize_config_profile(profile, include_secrets=True)
                            prof_modules = prof_data.get("modules_schema") or []
                            # Fusion modules : profil puis surcharges du cluster par nom de module
                            merged_by_name: dict[str, dict[str, Any]] = {}
                            for m in prof_modules:
                                if isinstance(m, dict) and m.get("name"):
                                    merged_by_name[m["name"]] = dict(m)
                            for m in cluster_modules:
                                if isinstance(m, dict) and m.get("name"):
                                    merged_by_name[m["name"]] = dict(m)
                            modules_schema = list(merged_by_name.values())

                            # Résolution des connexions d'infrastructure associées au profil
                            conn_db_cfg, conn_cs_cfg = await self.resolve_profile_connections(session, profile)

                            # Fusion DB : champs manuels du profil puis valeurs des connexions liées (source de vérité)
                            merged_db = dict(prof_data.get("database") or {})
                            merged_db.update(conn_db_cfg)

                            # Fusion cluster_sync : profil -> connexion Redis liée -> surcharge cluster
                            merged_cs = dict(prof_data.get("cluster_sync") or {})
                            merged_cs.update(conn_cs_cfg)
                            if isinstance(cluster_sync_config, dict):
                                merged_cs.update(cluster_sync_config)
                            cluster_sync_config = merged_cs or None

                            group_config = {
                                "profile_id": profile.id,
                                "profile_name": profile.name,
                                "profile_slug": profile.slug,
                                "profile_role": profile.role,
                                "profile_version": int(profile.version or 1),
                                "database": merged_db,
                                "cluster_sync": merged_cs,
                                "supervisor": prof_data.get("supervisor") or {},
                            }
                        else:
                            modules_schema = cluster_modules
                    else:
                        modules_schema = cluster_modules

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
                "group_config": group_config,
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

