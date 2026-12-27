"""Gestion des profils de configuration réutilisables (Group Config) assignables aux clusters."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit
from .common import *  # noqa: F401,F403

SECRET_MASK = "********"

_DATABASE_ALLOWED_KEYS = {
    "db_host",
    "db_port",
    "db_name",
    "db_user",
    "db_password",
    "pgbouncer_enabled",
    "use_nullpool",
    "statement_cache_size",
    "pool_size",
    "max_overflow",
    "pool_recycle",
    "pool_timeout",
    "command_timeout",
    "read_replica_url",
    "direct_url",
}

_CLUSTER_SYNC_ALLOWED_KEYS = {
    "cluster_bus_backend",
    "cluster_redis_mode",
    "cluster_redis_url",
    "cluster_redis_host",
    "cluster_redis_port",
    "cluster_redis_password",
    "cluster_redis_db",
    "cluster_redis_channel",
    "redis_key_prefix",
}

_SUPERVISOR_ALLOWED_KEYS = {
    "heartbeat_interval_sec",
    "telemetry_enabled",
    "auto_sync",
    "num_workers",
}


def _mask_url_credentials(raw_url: str | None) -> str:
    """Masque le mot de passe d'une URL PostgreSQL/Redis pour l'affichage admin."""
    if not raw_url or not isinstance(raw_url, str):
        return ""
    raw = raw_url.strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        if parts.password:
            user = parts.username or ""
            host = parts.hostname or ""
            port = f":{parts.port}" if parts.port else ""
            netloc = f"{user}:{SECRET_MASK}@{host}{port}"
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        pass
    return raw


class SupervisorConfigProfilesMixin:
    """CRUD des profils de configuration de groupe avec chiffrement des secrets au repos."""

    def _encrypt_json_section(self, payload: dict[str, Any] | None) -> str | None:
        if not payload:
            return None
        sec = self.get_security()
        return sec.encrypt_secret(json.dumps(payload, ensure_ascii=False))

    def _decrypt_json_section(self, encrypted: str | None) -> dict[str, Any]:
        if not encrypted:
            return {}
        sec = self.get_security()
        raw = sec.decrypt_secret(encrypted)
        if not raw:
            return {}
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    @staticmethod
    def _sanitize_database_section(
        incoming: dict[str, Any] | None,
        existing: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        existing = existing or {}
        if not isinstance(incoming, dict):
            return dict(existing)
        out: dict[str, Any] = {}
        for key in _DATABASE_ALLOWED_KEYS:
            if key not in incoming:
                continue
            val = incoming[key]
            if key == "db_password":
                if val in (None, "", SECRET_MASK):
                    if existing.get("db_password"):
                        out["db_password"] = existing["db_password"]
                else:
                    out["db_password"] = str(val)
            elif key in ("read_replica_url", "direct_url"):
                s_val = str(val or "").strip()
                if SECRET_MASK in s_val and existing.get(key):
                    out[key] = existing[key]
                elif s_val:
                    out[key] = s_val
            elif key in ("pgbouncer_enabled", "use_nullpool"):
                out[key] = bool(val)
            elif key in ("pool_size", "max_overflow", "pool_recycle", "pool_timeout", "command_timeout", "statement_cache_size"):
                if val is not None and str(val).strip() != "":
                    out[key] = int(val)
            else:
                s_val = str(val or "").strip()
                if s_val != "":
                    out[key] = s_val
        return out

    @staticmethod
    def _sanitize_cluster_sync_section(
        incoming: dict[str, Any] | None,
        existing: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        existing = existing or {}
        if not isinstance(incoming, dict):
            return dict(existing)
        out: dict[str, Any] = {}
        for key in _CLUSTER_SYNC_ALLOWED_KEYS:
            if key not in incoming:
                continue
            val = incoming[key]
            if key == "cluster_redis_password":
                if val in (None, "", SECRET_MASK):
                    if existing.get("cluster_redis_password"):
                        out["cluster_redis_password"] = existing["cluster_redis_password"]
                else:
                    out["cluster_redis_password"] = str(val)
            elif key == "cluster_redis_url":
                s_val = str(val or "").strip()
                if SECRET_MASK in s_val and existing.get("cluster_redis_url"):
                    out["cluster_redis_url"] = existing["cluster_redis_url"]
                elif s_val:
                    out["cluster_redis_url"] = s_val
            elif val is not None and str(val).strip() != "":
                out[key] = val
        return out

    @staticmethod
    def _sanitize_supervisor_section(incoming: dict[str, Any] | None) -> dict[str, Any]:
        if not isinstance(incoming, dict):
            return {}
        out: dict[str, Any] = {}
        if incoming.get("heartbeat_interval_sec") is not None and str(incoming["heartbeat_interval_sec"]).strip() != "":
            out["heartbeat_interval_sec"] = max(5, min(300, int(incoming["heartbeat_interval_sec"])))
        if "telemetry_enabled" in incoming and incoming["telemetry_enabled"] is not None:
            out["telemetry_enabled"] = bool(incoming["telemetry_enabled"])
        if "auto_sync" in incoming and incoming["auto_sync"] is not None:
            out["auto_sync"] = bool(incoming["auto_sync"])
        if incoming.get("num_workers") is not None and str(incoming["num_workers"]).strip() != "":
            out["num_workers"] = max(1, min(64, int(incoming["num_workers"])))
        return out

    def _serialize_config_profile(self, p: SupervisorConfigProfileModel, *, include_secrets: bool = False) -> dict[str, Any]:
        db_cfg = self._decrypt_json_section(p.database_config_enc)
        cs_cfg = self._decrypt_json_section(p.cluster_sync_config_enc)
        if not include_secrets:
            if db_cfg.get("db_password"):
                db_cfg["db_password"] = SECRET_MASK
            if db_cfg.get("read_replica_url"):
                db_cfg["read_replica_url"] = _mask_url_credentials(db_cfg["read_replica_url"])
            if db_cfg.get("direct_url"):
                db_cfg["direct_url"] = _mask_url_credentials(db_cfg["direct_url"])
            if cs_cfg.get("cluster_redis_password"):
                cs_cfg["cluster_redis_password"] = SECRET_MASK
            if cs_cfg.get("cluster_redis_url"):
                cs_cfg["cluster_redis_url"] = _mask_url_credentials(cs_cfg["cluster_redis_url"])

        try:
            sup_cfg = json.loads(p.supervisor_config_json or "{}")
        except Exception:
            sup_cfg = {}
        try:
            mods = json.loads(p.modules_schema_json or "[]")
        except Exception:
            mods = []

        return {
            "id": p.id,
            "name": p.name,
            "slug": p.slug,
            "description": p.description or "",
            "role": p.role or "general",
            "primary_db_connection_id": getattr(p, "primary_db_connection_id", None),
            "read_replica_connection_id": getattr(p, "read_replica_connection_id", None),
            "direct_db_connection_id": getattr(p, "direct_db_connection_id", None),
            "redis_connection_id": getattr(p, "redis_connection_id", None),
            "database": db_cfg,
            "cluster_sync": cs_cfg,
            "supervisor": sup_cfg,
            "modules_schema": mods,
            "version": int(p.version or 1),
            "created_by": p.created_by,
            "created_at": p.created_at.isoformat() if p.created_at else None,
            "updated_at": p.updated_at.isoformat() if p.updated_at else None,
        }

    async def list_config_profiles(self) -> list[dict[str, Any]]:
        async with self.app.db.get_session() as session:
            res = await session.execute(
                select(SupervisorConfigProfileModel).order_by(desc(SupervisorConfigProfileModel.created_at))
            )
            return [self._serialize_config_profile(p, include_secrets=False) for p in res.scalars().all()]

    async def create_config_profile(
        self, data: dict[str, Any], actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        name = str(data.get("name") or "").strip()
        if not name:
            return {"success": False, "error": "Le nom du profil de configuration est requis."}, 400
        raw_slug = str(data.get("slug") or name).strip().lower()
        slug = re.sub(r"[^a-z0-9_-]+", "-", raw_slug).strip("-") or gen_id_by_uuid4(prefix="prof-")
        role = str(data.get("role") or "general").strip().lower()[:64] or "general"

        db_cfg = self._sanitize_database_section(data.get("database"))
        cs_cfg = self._sanitize_cluster_sync_section(data.get("cluster_sync"))
        sup_cfg = self._sanitize_supervisor_section(data.get("supervisor"))
        modules_schema = data.get("modules_schema") if isinstance(data.get("modules_schema"), list) else []

        async with self.app.db.get_session() as session:
            existing = await session.execute(select(SupervisorConfigProfileModel).filter_by(slug=slug))
            if existing.scalar():
                return {"success": False, "error": f"Un profil avec le slug '{slug}' existe déjà."}, 409

            conn_fields = {}
            for field in (
                "primary_db_connection_id",
                "read_replica_connection_id",
                "direct_db_connection_id",
                "redis_connection_id",
            ):
                cid = (data.get(field) or "").strip() or None
                if cid:
                    c_res = await session.execute(select(SupervisorConnectionModel).filter_by(id=cid))
                    if not c_res.scalar():
                        return {"success": False, "error": f"Connexion introuvable pour '{field}'."}, 404
                conn_fields[field] = cid

            profile = SupervisorConfigProfileModel(
                id=gen_id_by_uuid4(prefix="cfgp_"),
                name=name,
                slug=slug,
                description=str(data.get("description") or ""),
                role=role,
                primary_db_connection_id=conn_fields["primary_db_connection_id"],
                read_replica_connection_id=conn_fields["read_replica_connection_id"],
                direct_db_connection_id=conn_fields["direct_db_connection_id"],
                redis_connection_id=conn_fields["redis_connection_id"],
                database_config_enc=self._encrypt_json_section(db_cfg),
                cluster_sync_config_enc=self._encrypt_json_section(cs_cfg),
                supervisor_config_json=json.dumps(sup_cfg, ensure_ascii=False),
                modules_schema_json=json.dumps(modules_schema, ensure_ascii=False),
                version=1,
                created_by=actor,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            session.add(profile)
            await session.commit()

        await self.log_audit("config_profile.create", actor=actor, details={"profile_id": profile.id, "slug": slug})
        return {"success": True, "data": self._serialize_config_profile(profile, include_secrets=False)}, 201

    async def update_config_profile(
        self, profile_id: str, data: dict[str, Any], actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorConfigProfileModel).filter_by(id=profile_id))
            profile = res.scalar()
            if not profile:
                return {"success": False, "error": "Profil de configuration introuvable."}, 404

            if "name" in data and str(data["name"]).strip():
                profile.name = str(data["name"]).strip()
            if "description" in data:
                profile.description = str(data["description"] or "")
            if "role" in data and str(data["role"]).strip():
                profile.role = str(data["role"]).strip().lower()[:64]
            for field in (
                "primary_db_connection_id",
                "read_replica_connection_id",
                "direct_db_connection_id",
                "redis_connection_id",
            ):
                if field in data:
                    cid = (data.get(field) or "").strip() or None
                    if cid:
                        c_res = await session.execute(select(SupervisorConnectionModel).filter_by(id=cid))
                        if not c_res.scalar():
                            return {"success": False, "error": f"Connexion introuvable pour '{field}'."}, 404
                    setattr(profile, field, cid)
            if "database" in data:
                existing_db = self._decrypt_json_section(profile.database_config_enc)
                sanitized_db = self._sanitize_database_section(data.get("database"), existing=existing_db)
                profile.database_config_enc = self._encrypt_json_section(sanitized_db)
            if "cluster_sync" in data:
                existing_cs = self._decrypt_json_section(profile.cluster_sync_config_enc)
                sanitized_cs = self._sanitize_cluster_sync_section(data.get("cluster_sync"), existing=existing_cs)
                profile.cluster_sync_config_enc = self._encrypt_json_section(sanitized_cs)
            if "supervisor" in data:
                sanitized_sup = self._sanitize_supervisor_section(data.get("supervisor"))
                profile.supervisor_config_json = json.dumps(sanitized_sup, ensure_ascii=False)
            if "modules_schema" in data and isinstance(data["modules_schema"], list):
                profile.modules_schema_json = json.dumps(data["modules_schema"], ensure_ascii=False)

            profile.version = int(profile.version or 0) + 1
            profile.updated_at = datetime.utcnow()

            # Incrémenter manifest_version sur tous les clusters rattachés à ce profil
            c_res = await session.execute(select(SupervisorClusterModel).filter_by(config_profile_id=profile_id))
            bumped_clusters: list[str] = []
            for cluster in c_res.scalars().all():
                cluster.manifest_version = int(cluster.manifest_version or 0) + 1
                cluster.updated_at = datetime.utcnow()
                bumped_clusters.append(cluster.id)

            await session.commit()

        await self.log_audit(
            "config_profile.update",
            actor=actor,
            details={"profile_id": profile_id, "version": profile.version, "clusters_bumped": bumped_clusters},
        )
        return {"success": True, "data": self._serialize_config_profile(profile, include_secrets=False)}, 200

    async def delete_config_profile(
        self, profile_id: str, actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorConfigProfileModel).filter_by(id=profile_id))
            profile = res.scalar()
            if not profile:
                return {"success": False, "error": "Profil de configuration introuvable."}, 404

            # Détacher proprement les clusters liés avant suppression
            c_res = await session.execute(select(SupervisorClusterModel).filter_by(config_profile_id=profile_id))
            for cluster in c_res.scalars().all():
                cluster.config_profile_id = None
                cluster.manifest_version = int(cluster.manifest_version or 0) + 1
                cluster.updated_at = datetime.utcnow()

            await session.delete(profile)
            await session.commit()

        await self.log_audit("config_profile.delete", actor=actor, details={"profile_id": profile_id})
        return {"success": True, "message": "Profil supprimé et détaché des clusters."}, 200
