"""Gestion des connexions d'infrastructure centralisées (PostgreSQL, PgBouncer, Read Replica, Redis) et tests en direct."""

from __future__ import annotations

import time
from urllib.parse import quote
from sqlalchemy import or_
from .common import *  # noqa: F401,F403

CONNECTION_SECRET_MASK = "********"
VALID_CONNECTION_KINDS = ("postgres_primary", "pgbouncer", "postgres_replica", "postgres_direct", "redis")
POSTGRES_KINDS = ("postgres_primary", "pgbouncer", "postgres_replica", "postgres_direct")


def _default_port_for_kind(kind: str) -> int:
    if kind == "pgbouncer":
        return 6432
    if kind == "redis":
        return 6379
    return 5432


class SupervisorConnectionsMixin:
    """CRUD, test de connectivité en direct et résolution dans les profils de groupe."""

    def _serialize_connection(self, c: SupervisorConnectionModel, *, include_secrets: bool = False) -> dict[str, Any]:
        sec = self.get_security()
        password = sec.decrypt_secret(c.password_enc) if c.password_enc else ""
        extra_raw = sec.decrypt_secret(c.extra_options_enc) if c.extra_options_enc else ""
        try:
            extra = json.loads(extra_raw) if extra_raw else {}
            if not isinstance(extra, dict):
                extra = {}
        except Exception:
            extra = {}

        return {
            "id": c.id,
            "name": c.name,
            "slug": c.slug,
            "kind": c.kind,
            "description": c.description or "",
            "host": c.host,
            "port": int(c.port or _default_port_for_kind(c.kind)),
            "database_name": c.database_name or "",
            "username": c.username or "",
            "password": password if include_secrets else (CONNECTION_SECRET_MASK if password else ""),
            "has_password": bool(password),
            "extra_options": extra,
            "last_test_status": c.last_test_status or "untested",
            "last_test_latency_ms": c.last_test_latency_ms,
            "last_test_message": c.last_test_message,
            "last_tested_at": c.last_tested_at.isoformat() if c.last_tested_at else None,
            "created_by": c.created_by,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "updated_at": c.updated_at.isoformat() if c.updated_at else None,
        }

    @staticmethod
    def _build_postgres_url(host: str, port: int, database_name: str, username: str, password: str) -> str:
        user_q = quote(username or "postgres", safe="")
        pwd_q = quote(password or "", safe="")
        db_q = quote(database_name or "postgres", safe="")
        auth = f"{user_q}:{pwd_q}" if password else user_q
        return f"postgresql://{auth}@{host}:{int(port)}/{db_q}"

    @staticmethod
    async def _probe_postgres(
        *,
        kind: str,
        host: str,
        port: int,
        database_name: str,
        username: str,
        password: str,
    ) -> tuple[bool, int, str, dict[str, Any]]:
        from core.orm import create_async_engine
        from core.orm.model import text
        from sqlalchemy.pool import NullPool

        t0 = time.perf_counter()
        raw_url = SupervisorConnectionsMixin._build_postgres_url(host, port, database_name, username, password)
        async_url = raw_url.replace("postgresql://", "postgresql+asyncpg://", 1)

        connect_args: dict[str, Any] = {"timeout": 8, "command_timeout": 8}
        if kind == "pgbouncer":
            connect_args["statement_cache_size"] = 0
            connect_args["prepared_statement_cache_size"] = 0

        engine = create_async_engine(async_url, poolclass=NullPool, connect_args=connect_args)
        try:
            async with engine.connect() as conn:
                row = (await conn.execute(text("SELECT version(), pg_is_in_recovery()"))).first()
            latency_ms = int(round((time.perf_counter() - t0) * 1000))
            pg_version = str(row[0]).split(",")[0] if row and row[0] else "PostgreSQL"
            in_recovery = bool(row[1]) if row and len(row) > 1 else False
            msg = f"Connexion OK ({pg_version}, {latency_ms} ms)"
            if kind == "postgres_replica" and not in_recovery:
                msg += " — Attention : ce nœud répond en tant que primaire (pg_is_in_recovery=false)."
            elif kind == "postgres_replica" and in_recovery:
                msg += " — Réplicat lecteur confirmé."
            return True, latency_ms, msg, {"server_version": pg_version, "in_recovery": in_recovery}
        except Exception as exc:
            latency_ms = int(round((time.perf_counter() - t0) * 1000))
            return False, latency_ms, f"Échec connexion PostgreSQL : {str(exc)}", {}
        finally:
            try:
                await engine.dispose()
            except Exception:
                pass

    @staticmethod
    async def _probe_redis(
        *,
        host: str,
        port: int,
        password: str,
        extra_options: dict[str, Any] | None = None,
    ) -> tuple[bool, int, str, dict[str, Any]]:
        extra = extra_options or {}
        t0 = time.perf_counter()
        try:
            import redis.asyncio as aioredis  # type: ignore[import-untyped]
        except Exception as exc:
            return False, 0, f"Client redis.asyncio indisponible : {str(exc)}", {}

        db_idx = int(extra.get("redis_db", 0) or 0)
        client = aioredis.Redis(
            host=host,
            port=int(port),
            password=password or None,
            db=db_idx,
            socket_connect_timeout=5,
            socket_timeout=5,
            decode_responses=True,
        )
        try:
            pong = await client.ping()
            info = await client.info("server")
            latency_ms = int(round((time.perf_counter() - t0) * 1000))
            redis_ver = str((info or {}).get("redis_version") or "Redis")
            if pong:
                return True, latency_ms, f"Connexion Redis OK (v{redis_ver}, {latency_ms} ms)", {"server_version": redis_ver}
            return False, latency_ms, "Redis n'a pas répondu au PING.", {}
        except Exception as exc:
            latency_ms = int(round((time.perf_counter() - t0) * 1000))
            return False, latency_ms, f"Échec connexion Redis : {str(exc)}", {}
        finally:
            try:
                await client.aclose()
            except Exception:
                pass

    async def list_connections(self, kind: str | None = None) -> list[dict[str, Any]]:
        async with self.app.db.get_session() as session:
            stmt = select(SupervisorConnectionModel).order_by(desc(SupervisorConnectionModel.created_at))
            if kind and kind in VALID_CONNECTION_KINDS:
                stmt = stmt.filter_by(kind=kind)
            res = await session.execute(stmt)
            return [self._serialize_connection(c, include_secrets=False) for c in res.scalars().all()]

    async def create_connection(
        self, data: dict[str, Any], actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        name = str(data.get("name") or "").strip()
        kind = str(data.get("kind") or "").strip().lower()
        host = str(data.get("host") or "").strip()

        if not name:
            return {"success": False, "error": "Le nom de la connexion est requis."}, 400
        if kind not in VALID_CONNECTION_KINDS:
            return {"success": False, "error": f"Type de connexion invalide ({', '.join(VALID_CONNECTION_KINDS)})."}, 400
        if not host:
            return {"success": False, "error": "L'hôte (host) est requis."}, 400

        try:
            port = int(data.get("port") or _default_port_for_kind(kind))
        except (ValueError, TypeError):
            return {"success": False, "error": "Port invalide."}, 400
        if port < 1 or port > 65535:
            return {"success": False, "error": "Le port doit être compris entre 1 et 65535."}, 400

        raw_slug = str(data.get("slug") or name).strip().lower()
        slug = re.sub(r"[^a-z0-9_-]+", "-", raw_slug).strip("-") or gen_id_by_uuid4(prefix="conn-")
        sec = self.get_security()
        password = str(data.get("password") or "")
        extra = data.get("extra_options") if isinstance(data.get("extra_options"), dict) else {}

        async with self.app.db.get_session() as session:
            existing = await session.execute(select(SupervisorConnectionModel).filter_by(slug=slug))
            if existing.scalar():
                return {"success": False, "error": f"Une connexion avec le slug '{slug}' existe déjà."}, 409

            conn = SupervisorConnectionModel(
                id=gen_id_by_uuid4(prefix="scon_"),
                name=name,
                slug=slug,
                kind=kind,
                description=str(data.get("description") or ""),
                host=host,
                port=port,
                database_name=str(data.get("database_name") or "").strip() or None,
                username=str(data.get("username") or "").strip() or None,
                password_enc=sec.encrypt_secret(password) if password else None,
                extra_options_enc=sec.encrypt_secret(json.dumps(extra, ensure_ascii=False)) if extra else None,
                last_test_status="untested",
                created_by=actor,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            session.add(conn)
            await session.commit()

        await self.log_audit("connection.create", actor=actor, details={"connection_id": conn.id, "kind": kind, "host": host})
        return {"success": True, "data": self._serialize_connection(conn, include_secrets=False)}, 201

    async def _bump_profiles_and_clusters_for_connection(self, session, connection_id: str) -> tuple[list[str], list[str]]:
        p_res = await session.execute(
            select(SupervisorConfigProfileModel).where(
                or_(
                    SupervisorConfigProfileModel.primary_db_connection_id == connection_id,
                    SupervisorConfigProfileModel.read_replica_connection_id == connection_id,
                    SupervisorConfigProfileModel.direct_db_connection_id == connection_id,
                    SupervisorConfigProfileModel.redis_connection_id == connection_id,
                )
            )
        )
        profiles = p_res.scalars().all()
        bumped_profiles: list[str] = []
        bumped_clusters: list[str] = []
        now = datetime.utcnow()
        for prof in profiles:
            prof.version = int(prof.version or 0) + 1
            prof.updated_at = now
            bumped_profiles.append(prof.id)
            c_res = await session.execute(select(SupervisorClusterModel).filter_by(config_profile_id=prof.id))
            for cls in c_res.scalars().all():
                cls.manifest_version = int(cls.manifest_version or 0) + 1
                cls.updated_at = now
                bumped_clusters.append(cls.id)
        return bumped_profiles, bumped_clusters

    async def update_connection(
        self, connection_id: str, data: dict[str, Any], actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        sec = self.get_security()
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorConnectionModel).filter_by(id=connection_id))
            conn = res.scalar()
            if not conn:
                return {"success": False, "error": "Connexion introuvable."}, 404

            if "name" in data and str(data["name"]).strip():
                conn.name = str(data["name"]).strip()
            if "description" in data:
                conn.description = str(data["description"] or "")
            if "kind" in data and str(data["kind"]).strip().lower() in VALID_CONNECTION_KINDS:
                conn.kind = str(data["kind"]).strip().lower()
            if "host" in data and str(data["host"]).strip():
                conn.host = str(data["host"]).strip()
            if "port" in data and data["port"] is not None:
                port = int(data["port"])
                if port < 1 or port > 65535:
                    return {"success": False, "error": "Le port doit être compris entre 1 et 65535."}, 400
                conn.port = port
            if "database_name" in data:
                conn.database_name = str(data["database_name"] or "").strip() or None
            if "username" in data:
                conn.username = str(data["username"] or "").strip() or None
            if "password" in data:
                pwd = data["password"]
                if pwd not in (None, "", CONNECTION_SECRET_MASK):
                    conn.password_enc = sec.encrypt_secret(str(pwd))
            if "extra_options" in data and isinstance(data["extra_options"], dict):
                conn.extra_options_enc = sec.encrypt_secret(json.dumps(data["extra_options"], ensure_ascii=False))

            conn.updated_at = datetime.utcnow()
            bumped_profiles, bumped_clusters = await self._bump_profiles_and_clusters_for_connection(session, connection_id)
            await session.commit()

        await self.log_audit(
            "connection.update",
            actor=actor,
            details={
                "connection_id": connection_id,
                "profiles_bumped": bumped_profiles,
                "clusters_bumped": bumped_clusters,
            },
        )
        return {"success": True, "data": self._serialize_connection(conn, include_secrets=False)}, 200

    async def delete_connection(
        self, connection_id: str, actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorConnectionModel).filter_by(id=connection_id))
            conn = res.scalar()
            if not conn:
                return {"success": False, "error": "Connexion introuvable."}, 404

            # Détacher proprement des profils liés et incrémenter leurs clusters
            p_res = await session.execute(
                select(SupervisorConfigProfileModel).where(
                    or_(
                        SupervisorConfigProfileModel.primary_db_connection_id == connection_id,
                        SupervisorConfigProfileModel.read_replica_connection_id == connection_id,
                        SupervisorConfigProfileModel.direct_db_connection_id == connection_id,
                        SupervisorConfigProfileModel.redis_connection_id == connection_id,
                    )
                )
            )
            now = datetime.utcnow()
            for prof in p_res.scalars().all():
                if prof.primary_db_connection_id == connection_id:
                    prof.primary_db_connection_id = None
                if prof.read_replica_connection_id == connection_id:
                    prof.read_replica_connection_id = None
                if prof.direct_db_connection_id == connection_id:
                    prof.direct_db_connection_id = None
                if prof.redis_connection_id == connection_id:
                    prof.redis_connection_id = None
                prof.version = int(prof.version or 0) + 1
                prof.updated_at = now
                c_res = await session.execute(select(SupervisorClusterModel).filter_by(config_profile_id=prof.id))
                for cls in c_res.scalars().all():
                    cls.manifest_version = int(cls.manifest_version or 0) + 1
                    cls.updated_at = now

            await session.delete(conn)
            await session.commit()

        await self.log_audit("connection.delete", actor=actor, details={"connection_id": connection_id})
        return {"success": True, "message": "Connexion supprimée et détachée des profils."}, 200

    async def test_connection_payload(
        self, data: dict[str, Any], actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        """Teste une connexion ad-hoc (avant enregistrement ou depuis un formulaire)."""
        kind = str(data.get("kind") or "").strip().lower()
        host = str(data.get("host") or "").strip()
        if kind not in VALID_CONNECTION_KINDS or not host:
            return {"success": False, "error": "Type et hôte requis pour tester la connexion."}, 400

        port = int(data.get("port") or _default_port_for_kind(kind))
        database_name = str(data.get("database_name") or "postgres").strip()
        username = str(data.get("username") or "postgres").strip()
        password = str(data.get("password") or "")
        extra = data.get("extra_options") if isinstance(data.get("extra_options"), dict) else {}

        # Si on teste une connexion existante depuis le formulaire avec mot de passe masqué
        conn_id = data.get("id")
        if conn_id and password in ("", CONNECTION_SECRET_MASK):
            async with self.app.db.get_session() as session:
                res = await session.execute(select(SupervisorConnectionModel).filter_by(id=conn_id))
                existing = res.scalar()
                if existing and existing.password_enc:
                    password = self.get_security().decrypt_secret(existing.password_enc) or ""

        if kind in POSTGRES_KINDS:
            ok, latency_ms, msg, details = await self._probe_postgres(
                kind=kind, host=host, port=port, database_name=database_name, username=username, password=password
            )
        else:
            ok, latency_ms, msg, details = await self._probe_redis(
                host=host, port=port, password=password, extra_options=extra
            )

        await self.log_audit(
            "connection.test",
            actor=actor,
            status="ok" if ok else "error",
            details={"kind": kind, "host": host, "port": port, "latency_ms": latency_ms, "message": msg},
        )
        return {
            "success": ok,
            "data": {
                "status": "ok" if ok else "error",
                "latency_ms": latency_ms,
                "message": msg,
                "details": details,
            },
            "error": None if ok else msg,
        }, 200

    async def test_saved_connection(
        self, connection_id: str, actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        """Teste une connexion sauvegardée et enregistre son statut/latence en DB."""
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorConnectionModel).filter_by(id=connection_id))
            conn = res.scalar()
            if not conn:
                return {"success": False, "error": "Connexion introuvable."}, 404

            serialized = self._serialize_connection(conn, include_secrets=True)
            if conn.kind in POSTGRES_KINDS:
                ok, latency_ms, msg, details = await self._probe_postgres(
                    kind=conn.kind,
                    host=serialized["host"],
                    port=serialized["port"],
                    database_name=serialized["database_name"] or "postgres",
                    username=serialized["username"] or "postgres",
                    password=serialized["password"],
                )
            else:
                ok, latency_ms, msg, details = await self._probe_redis(
                    host=serialized["host"],
                    port=serialized["port"],
                    password=serialized["password"],
                    extra_options=serialized["extra_options"],
                )

            conn.last_test_status = "ok" if ok else "error"
            conn.last_test_latency_ms = latency_ms
            conn.last_test_message = msg
            conn.last_tested_at = datetime.utcnow()
            await session.commit()

        await self.log_audit(
            "connection.test_saved",
            actor=actor,
            status="ok" if ok else "error",
            details={"connection_id": connection_id, "latency_ms": latency_ms, "message": msg},
        )
        return {
            "success": ok,
            "data": {
                "connection": self._serialize_connection(conn, include_secrets=False),
                "status": conn.last_test_status,
                "latency_ms": latency_ms,
                "message": msg,
                "details": details,
            },
            "error": None if ok else msg,
        }, 200

    async def resolve_profile_connections(
        self, session, profile: SupervisorConfigProfileModel
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Résout les connexions référencées par un profil en sections `database` et `cluster_sync` déchiffrées."""
        conn_ids = [
            cid
            for cid in (
                getattr(profile, "primary_db_connection_id", None),
                getattr(profile, "read_replica_connection_id", None),
                getattr(profile, "direct_db_connection_id", None),
                getattr(profile, "redis_connection_id", None),
            )
            if cid
        ]
        if not conn_ids:
            return {}, {}

        c_res = await session.execute(
            select(SupervisorConnectionModel).where(SupervisorConnectionModel.id.in_(conn_ids))
        )
        conns = {c.id: self._serialize_connection(c, include_secrets=True) for c in c_res.scalars().all()}

        db_out: dict[str, Any] = {}
        cs_out: dict[str, Any] = {}

        primary = conns.get(getattr(profile, "primary_db_connection_id", None) or "")
        if primary:
            db_out["db_host"] = primary["host"]
            db_out["db_port"] = str(primary["port"])
            if primary["database_name"]:
                db_out["db_name"] = primary["database_name"]
            if primary["username"]:
                db_out["db_user"] = primary["username"]
            if primary["password"]:
                db_out["db_password"] = primary["password"]
            db_out["pgbouncer_enabled"] = primary["kind"] == "pgbouncer"
            extra = primary.get("extra_options") or {}
            if "use_nullpool" in extra:
                db_out["use_nullpool"] = bool(extra["use_nullpool"])
            if extra.get("statement_cache_size") is not None:
                db_out["statement_cache_size"] = int(extra["statement_cache_size"])

        replica = conns.get(getattr(profile, "read_replica_connection_id", None) or "")
        if replica:
            db_out["read_replica_url"] = self._build_postgres_url(
                replica["host"],
                replica["port"],
                replica["database_name"] or db_out.get("db_name") or "postgres",
                replica["username"] or db_out.get("db_user") or "postgres",
                replica["password"],
            )

        direct = conns.get(getattr(profile, "direct_db_connection_id", None) or "")
        if direct:
            db_out["direct_url"] = self._build_postgres_url(
                direct["host"],
                direct["port"],
                direct["database_name"] or db_out.get("db_name") or "postgres",
                direct["username"] or db_out.get("db_user") or "postgres",
                direct["password"],
            )

        redis_conn = conns.get(getattr(profile, "redis_connection_id", None) or "")
        if redis_conn:
            extra = redis_conn.get("extra_options") or {}
            cs_out["cluster_bus_backend"] = str(extra.get("cluster_bus_backend") or "redis")
            cs_out["cluster_redis_mode"] = str(extra.get("cluster_redis_mode") or "standalone")
            cs_out["cluster_redis_host"] = redis_conn["host"]
            cs_out["cluster_redis_port"] = str(redis_conn["port"])
            if redis_conn["password"]:
                cs_out["cluster_redis_password"] = redis_conn["password"]
            cs_out["cluster_redis_db"] = str(extra.get("redis_db", 0))
            if extra.get("redis_channel"):
                cs_out["cluster_redis_channel"] = str(extra["redis_channel"])
            if extra.get("redis_key_prefix"):
                cs_out["redis_key_prefix"] = str(extra["redis_key_prefix"])

        return db_out, cs_out
