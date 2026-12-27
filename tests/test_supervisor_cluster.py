import asyncio
import json
import os
import tempfile
import time
import unittest
import zipfile
from unittest.mock import AsyncMock, MagicMock, patch

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from base.controllers.api.hub import BaseHubAPIController
from base.controllers.api.languages import LanguagesAPIController
from base.controllers.api.modules import ModulesAPIController
from base.controllers.api.system import SystemAPIController
from base.services.supervision_guard import ensure_supervisor_caller, is_supervision_managed
from modules.melodi_supervisor_center.models import (
    SupervisorArtifactModel,
    SupervisorAuditLogModel,
    SupervisorClusterModel,
    SupervisorConfigProfileModel,
    SupervisorConnectionModel,
    SupervisorDeploymentModel,
    SupervisorDeploymentStepModel,
    SupervisorEnrollmentTokenModel,
    SupervisorInstanceModel,
)
from modules.melodi_supervisor_center.services.center_service import SupervisorCenterService
from modules.melodi_supervisor_center.services.security_service import SupervisorSecurityService
from modules.melodi_supervisor_instance.services.crypto_client import SupervisorCryptoClient


class _InMemoryDB:
    def __init__(self, db_path: str):
        self.engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", connect_args={"check_same_thread": False})

    async def init_tables(self):
        async with self.engine.begin() as conn:
            for model in (
                SupervisorConnectionModel,
                SupervisorConfigProfileModel,
                SupervisorClusterModel,
                SupervisorInstanceModel,
                SupervisorEnrollmentTokenModel,
                SupervisorArtifactModel,
                SupervisorDeploymentModel,
                SupervisorDeploymentStepModel,
                SupervisorAuditLogModel,
            ):
                await conn.run_sync(model.metadata.create_all)

    def get_session(self) -> AsyncSession:
        return AsyncSession(self.engine, expire_on_commit=False)

    async def close(self):
        await self.engine.dispose()


class TestSupervisorSecurityPrimitives(unittest.TestCase):
    def test_fernet_encrypt_decrypt_and_hmac_anti_replay(self):
        sec = SupervisorSecurityService("super-master-secret")
        plain = sec.generate_shared_secret()
        enc = sec.encrypt_secret(plain)
        self.assertNotEqual(enc, plain)
        self.assertEqual(sec.decrypt_secret(enc), plain)

        ts = str(int(time.time()))
        nonce = "nonce-unique-001"
        body = b'{"hello":"world"}'
        sig = sec.sign_request(plain, "POST", "/api/test", ts, nonce, body)

        ok, msg = sec.verify_request_signature(
            shared_secret=plain, method="POST", path="/api/test", timestamp=ts, nonce=nonce, signature=sig, body_bytes=body
        )
        self.assertTrue(ok, msg)

        # Replay with same nonce must fail
        ok_replay, msg_replay = sec.verify_request_signature(
            shared_secret=plain, method="POST", path="/api/test", timestamp=ts, nonce=nonce, signature=sig, body_bytes=body
        )
        self.assertFalse(ok_replay)
        self.assertIn("rejeu", msg_replay.lower())

        # Expired timestamp (>60s) must fail
        old_ts = str(int(time.time()) - 120)
        old_sig = sec.sign_request(plain, "POST", "/api/test", old_ts, "nonce-old", body)
        ok_old, _ = sec.verify_request_signature(
            shared_secret=plain, method="POST", path="/api/test", timestamp=old_ts, nonce="nonce-old", signature=old_sig, body_bytes=body
        )
        self.assertFalse(ok_old)

        # Tampered body must fail
        ok_tamper, _ = sec.verify_request_signature(
            shared_secret=plain, method="POST", path="/api/test", timestamp=ts, nonce="nonce-new", signature=sig, body_bytes=b'{"tampered":true}'
        )
        self.assertFalse(ok_tamper)

    def test_zip_slip_archive_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_zip = os.path.join(tmpdir, "evil.zip")
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../../evil.py", "print('pwn')")

            valid, err, _ = SupervisorSecurityService.validate_zip_archive(bad_zip)
            self.assertFalse(valid)
            self.assertIn("Zip-Slip", err)

            ok_cli, err_cli = SupervisorCryptoClient.verify_downloaded_zip(bad_zip)
            self.assertFalse(ok_cli)
            self.assertIn("Zip-Slip", err_cli)

    def test_https_enforced_in_prod(self):
        ok_prod, _ = SupervisorCryptoClient.validate_center_url("http://center.local", env="prod", allow_insecure_http=False)
        self.assertFalse(ok_prod)
        ok_https, cleaned = SupervisorCryptoClient.validate_center_url("https://center.example.com/", env="prod")
        self.assertTrue(ok_https)
        self.assertEqual(cleaned, "https://center.example.com")
        ok_dev, _ = SupervisorCryptoClient.validate_center_url("http://localhost:3000", env="dev")
        self.assertTrue(ok_dev)


class TestManagedModeGuardsAndHooks(unittest.TestCase):
    def test_managed_mode_blocks_admin_mutation_routes(self):
        app = MagicMock()
        app.supervision_mode = "managed"
        app.supervision_owner = "melodi_supervisor_instance"
        req = MagicMock()
        req.app = app
        req.params = {"mod": "melodi_invoicing"}
        req.query = {}
        req.json = {}
        req.files = {}
        req.form = {}

        resp = MagicMock()
        resp.render_json = lambda data, status_code=200: (data, status_code)

        async def _run():
            for handler in (
                ModulesAPIController.on_module_api,
                ModulesAPIController.off_module_api,
                ModulesAPIController.remove_module_api,
                ModulesAPIController.upload_module_to_install,
                ModulesAPIController.upload_core_to_update,
                LanguagesAPIController.upload_language_zip_api,
                LanguagesAPIController.delete_language_api,
                BaseHubAPIController.install_remote_module_api,
                BaseHubAPIController.update_remote_core_api,
                SystemAPIController.restart_server,
            ):
                res = await handler(req, resp)
                data, code = res
                self.assertEqual(code, 403, f"{handler.__name__} should return 403 in managed mode")
                self.assertEqual(data.get("code"), "SUPERVISION_MANAGED")

        asyncio.run(_run())

    def test_ensure_supervisor_caller_guard(self):
        app = MagicMock()
        app.supervision_owner = None
        ok, _ = ensure_supervisor_caller(app, {"_caller_module": "melodi_supervisor_instance"})
        self.assertFalse(ok)

        app.supervision_owner = "melodi_supervisor_instance"
        ok_bad, _ = ensure_supervisor_caller(app, {"_caller_module": "evil_module"})
        self.assertFalse(ok_bad)
        ok_good, _ = ensure_supervisor_caller(app, {"_caller_module": "melodi_supervisor_instance"})
        self.assertTrue(ok_good)
        self.assertFalse(is_supervision_managed(MagicMock(supervision_mode="standalone")))


class TestSupervisorCenterEndToEnd(unittest.TestCase):
    def test_otp_pairing_hmac_manifest_rolling_and_circuit_breaker(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmpdir:
                db = _InMemoryDB(os.path.join(tmpdir, "sup_center.db"))
                await db.init_tables()

                mock_app = MagicMock()
                mock_app.db = db
                mock_app.config = MagicMock()
                mock_app.config.secret_key = "test-center-secret"
                mock_app.config.PATH_DIR_RACINE = tmpdir
                mock_module = MagicMock()
                mock_module.app = mock_app

                svc = SupervisorCenterService(mock_module)

                # 1. Create cluster
                c_res, c_code = await svc.create_cluster({"name": "Prod EU", "slug": "prod-eu"}, actor="admin")
                self.assertEqual(c_code, 201)
                cluster_id = c_res["data"]["id"]

                # 2. Generate OTP token
                t_res, t_code = await svc.create_enrollment_token(cluster_id=cluster_id, ttl_minutes=15, actor="admin")
                self.assertEqual(t_code, 201)
                raw_otp = t_res["data"]["token"]

                # 3. Pair instance succeeds
                p_res, p_code = await svc.pair_instance(
                    {"enrollment_token": raw_otp, "name": "Instance-1", "boot_ts": "1000"},
                    client_ip="10.0.0.1",
                )
                self.assertEqual(p_code, 201)
                inst_id = p_res["data"]["instance_id"]
                api_key = p_res["data"]["api_key"]
                shared_secret = p_res["data"]["shared_secret"]

                # 4. Reusing OTP must fail
                p2_res, p2_code = await svc.pair_instance(
                    {"enrollment_token": raw_otp, "name": "Instance-2"}
                )
                self.assertEqual(p2_code, 401)

                # 6. Signed agent auth + signed manifest verification
                hdrs = SupervisorCryptoClient.build_signed_headers(
                    instance_id=inst_id,
                    api_key=api_key,
                    shared_secret=shared_secret,
                    method="GET",
                    path="/api/melodi_supervisor_center/agent/manifest",
                )
                inst_obj, msg, auth_code = await svc.authenticate_agent_request(
                    instance_id=hdrs["X-Supervisor-Instance-Id"],
                    api_key=hdrs["X-Supervisor-Api-Key"],
                    method="GET",
                    path="/api/melodi_supervisor_center/agent/manifest",
                    timestamp=hdrs["X-Supervisor-Timestamp"],
                    nonce=hdrs["X-Supervisor-Nonce"],
                    signature=hdrs["X-Supervisor-Signature"],
                    body_bytes=b"",
                )
                self.assertEqual(auth_code, 200, msg)
                self.assertIsNotNone(inst_obj)

                m_res, m_code = await svc.build_signed_manifest(inst_id)
                self.assertEqual(m_code, 200)
                self.assertTrue(
                    SupervisorCryptoClient.verify_manifest_signature(shared_secret, m_res["manifest"], m_res["signature"])
                )

                # 7. Rolling deployment + circuit breaker on error report
                dep_res, dep_code = await svc.start_rolling_deployment(cluster_id=cluster_id, actor="admin")
                self.assertEqual(dep_code, 201)
                await svc.process_agent_report(inst_id, {"status": "error", "error": "SHA mismatch"})
                deps = await svc.list_deployments()
                self.assertEqual(deps[0]["status"], "halted")
                self.assertTrue(deps[0]["circuit_breaker_triggered"])

                # 8. Revoking instance immediately blocks auth (403)
                await svc.update_instance_status(inst_id, "revoked", actor="admin")
                hdrs2 = SupervisorCryptoClient.build_signed_headers(
                    instance_id=inst_id,
                    api_key=api_key,
                    shared_secret=shared_secret,
                    method="GET",
                    path="/api/melodi_supervisor_center/agent/manifest",
                )
                inst_rev, _, rev_code = await svc.authenticate_agent_request(
                    instance_id=hdrs2["X-Supervisor-Instance-Id"],
                    api_key=hdrs2["X-Supervisor-Api-Key"],
                    method="GET",
                    path="/api/melodi_supervisor_center/agent/manifest",
                    timestamp=hdrs2["X-Supervisor-Timestamp"],
                    nonce=hdrs2["X-Supervisor-Nonce"],
                    signature=hdrs2["X-Supervisor-Signature"],
                    body_bytes=b"",
                )
                self.assertIsNone(inst_rev)
                self.assertEqual(rev_code, 403)

                await db.close()

        asyncio.run(_run())

    def test_config_profiles_multi_use_tokens_pending_approval_and_telemetry(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmpdir:
                db = _InMemoryDB(os.path.join(tmpdir, "sup_profiles.db"))
                await db.init_tables()

                mock_app = MagicMock()
                mock_app.db = db
                mock_app.config = MagicMock()
                mock_app.config.secret_key = "test-profile-secret"
                mock_app.config.PATH_DIR_RACINE = tmpdir
                mock_module = MagicMock()
                mock_module.app = mock_app

                svc = SupervisorCenterService(mock_module)

                # 1. Créer un profil réutilisable avec DB + PgBouncer + Read Replica
                p_res, p_code = await svc.create_config_profile(
                    {
                        "name": "Prod EU PgBouncer",
                        "role": "prod",
                        "database": {
                            "db_host": "pgbouncer-eu.internal",
                            "db_port": "6432",
                            "db_name": "melodi_prod",
                            "db_user": "melodi_app",
                            "db_password": "super-db-password",
                            "pgbouncer_enabled": True,
                            "pool_size": 20,
                            "read_replica_url": "postgresql://reader:rep-pass@pg-rep-eu.internal:5432/melodi_prod",
                        },
                        "supervisor": {"heartbeat_interval_sec": 30, "num_workers": 4, "auto_sync": True},
                    },
                    actor="admin",
                )
                self.assertEqual(p_code, 201)
                profile_id = p_res["data"]["id"]
                # Secrets masqués en lecture admin
                self.assertEqual(p_res["data"]["database"]["db_password"], "********")
                self.assertIn("********", p_res["data"]["database"]["read_replica_url"])

                # 2. Créer un cluster rattaché au profil avec approbation manuelle
                c_res, c_code = await svc.create_cluster(
                    {
                        "name": "Cluster EU",
                        "config_profile_id": profile_id,
                        "auto_approve_enrollment": False,
                    },
                    actor="admin",
                )
                self.assertEqual(c_code, 201)
                cluster_id = c_res["data"]["id"]
                self.assertEqual(c_res["data"]["config_profile_id"], profile_id)
                self.assertFalse(c_res["data"]["auto_approve_enrollment"])

                # 3. Créer un jeton flotte multi-usage (max_uses=3)
                tok_res, tok_code = await svc.create_enrollment_token(
                    cluster_id=cluster_id, label="Fleet EU", ttl_minutes=1440, max_uses=3, actor="admin"
                )
                self.assertEqual(tok_code, 201)
                fleet_token = tok_res["data"]["token"]
                token_id = tok_res["data"]["id"]

                # 4. Pairage instance 1 → pending_approval
                pair_res, pair_code = await svc.pair_instance(
                    {
                        "enrollment_token": fleet_token,
                        "name": "Node-EU-01",
                        "node_fingerprint": "fp-node-eu-01",
                        "telemetry": {"master_pid": 4242, "process_count": 4, "memory_used_mb": 512, "cpu_percent": 18.5},
                    },
                    client_ip="10.10.1.10",
                )
                self.assertEqual(pair_code, 201)
                inst_id = pair_res["data"]["instance_id"]
                api_key = pair_res["data"]["api_key"]
                shared_secret = pair_res["data"]["shared_secret"]
                self.assertEqual(pair_res["data"]["status"], "pending_approval")

                # Heartbeat autorisé en pending_approval mais sans sync
                hb_res, hb_code = await svc.process_heartbeat(
                    inst_id,
                    {"hostname": "eu-01", "telemetry": {"master_pid": 4242, "process_count": 4, "memory_used_mb": 640, "host_memory_total_mb": 8192, "cpu_percent": 22.0}},
                    client_ip="10.10.1.10",
                )
                self.assertEqual(hb_code, 200)
                self.assertTrue(hb_res["data"]["pending_approval"])
                self.assertFalse(hb_res["data"]["needs_sync"])
                self.assertEqual(hb_res["data"]["heartbeat_interval_sec"], 30)

                # Manifeste refusé (403) tant que non approuvé
                hdrs_pending = SupervisorCryptoClient.build_signed_headers(
                    instance_id=inst_id,
                    api_key=api_key,
                    shared_secret=shared_secret,
                    method="GET",
                    path="/api/melodi_supervisor_center/agent/manifest",
                )
                inst_auth, _, auth_code = await svc.authenticate_agent_request(
                    instance_id=hdrs_pending["X-Supervisor-Instance-Id"],
                    api_key=hdrs_pending["X-Supervisor-Api-Key"],
                    method="GET",
                    path="/api/melodi_supervisor_center/agent/manifest",
                    timestamp=hdrs_pending["X-Supervisor-Timestamp"],
                    nonce=hdrs_pending["X-Supervisor-Nonce"],
                    signature=hdrs_pending["X-Supervisor-Signature"],
                    body_bytes=b"",
                )
                self.assertIsNone(inst_auth)
                self.assertEqual(auth_code, 403)

                # 5. Approbation admin → manifeste contient la group_config déchiffrée
                await svc.update_instance_status(inst_id, "active", actor="admin")
                m_res, m_code = await svc.build_signed_manifest(inst_id)
                self.assertEqual(m_code, 200)
                gc = m_res["manifest"]["group_config"]
                self.assertEqual(gc["profile_id"], profile_id)
                self.assertEqual(gc["database"]["db_host"], "pgbouncer-eu.internal")
                self.assertEqual(gc["database"]["db_password"], "super-db-password")
                self.assertTrue(gc["database"]["pgbouncer_enabled"])
                self.assertEqual(gc["database"]["read_replica_url"], "postgresql://reader:rep-pass@pg-rep-eu.internal:5432/melodi_prod")

                # Vérification télémétrie persistée dans list_instances
                instances = await svc.list_instances()
                self.assertEqual(len(instances), 1)
                self.assertEqual(instances[0]["master_pid"], 4242)
                self.assertEqual(instances[0]["process_count"], 4)
                self.assertEqual(instances[0]["memory_used_mb"], 640)

                # 6. Ré-enrôlement idempotent avec même node_fingerprint → pas de doublon
                pair_dup, dup_code = await svc.pair_instance(
                    {"enrollment_token": fleet_token, "name": "Node-EU-01", "node_fingerprint": "fp-node-eu-01"}
                )
                self.assertEqual(dup_code, 201)
                self.assertEqual(pair_dup["data"]["instance_id"], inst_id)

                # 7. Mise à jour du profil avec mot de passe masqué → préserve le secret & bump cluster manifest
                upd_res, upd_code = await svc.update_config_profile(
                    profile_id,
                    {"database": {"db_host": "pgbouncer-eu-v2.internal", "db_password": "********", "pgbouncer_enabled": True}},
                    actor="admin",
                )
                self.assertEqual(upd_code, 200)
                m2_res, _ = await svc.build_signed_manifest(inst_id)
                self.assertEqual(m2_res["manifest"]["manifest_version"], 2)
                self.assertEqual(m2_res["manifest"]["group_config"]["database"]["db_host"], "pgbouncer-eu-v2.internal")
                self.assertEqual(m2_res["manifest"]["group_config"]["database"]["db_password"], "super-db-password")

                # 8. Révocation du jeton flotte → bloque les futurs pairages
                rev_res, rev_code = await svc.revoke_enrollment_token(token_id, actor="admin")
                self.assertEqual(rev_code, 200)
                _, fail_code = await svc.pair_instance({"enrollment_token": fleet_token, "name": "Node-EU-02"})
                self.assertEqual(fail_code, 401)

                await db.close()

        asyncio.run(_run())

    def test_connections_registry_live_test_profile_association_and_propagation(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmpdir:
                db = _InMemoryDB(os.path.join(tmpdir, "sup_conns.db"))
                await db.init_tables()

                mock_app = MagicMock()
                mock_app.db = db
                mock_app.config = MagicMock()
                mock_app.config.secret_key = "test-conn-secret"
                mock_app.config.PATH_DIR_RACINE = tmpdir
                mock_module = MagicMock()
                mock_module.app = mock_app

                svc = SupervisorCenterService(mock_module)

                # 1. Créer 4 connexions : PgBouncer, Read Replica, Direct PG, Redis
                pgb_res, pgb_code = await svc.create_connection(
                    {
                        "name": "PgBouncer Prod",
                        "kind": "pgbouncer",
                        "host": "pgbouncer.internal",
                        "port": 6432,
                        "database_name": "melodi_prod",
                        "username": "melodi_app",
                        "password": "secret-pgb-pwd",
                    },
                    actor="admin",
                )
                self.assertEqual(pgb_code, 201)
                self.assertEqual(pgb_res["data"]["password"], "********")
                pgb_id = pgb_res["data"]["id"]

                rep_res, rep_code = await svc.create_connection(
                    {
                        "name": "Replica Lecteur EU",
                        "kind": "postgres_replica",
                        "host": "pg-replica.internal",
                        "port": 5432,
                        "database_name": "melodi_prod",
                        "username": "melodi_ro",
                        "password": "secret-ro-pwd",
                    },
                    actor="admin",
                )
                self.assertEqual(rep_code, 201)
                rep_id = rep_res["data"]["id"]

                dir_res, dir_code = await svc.create_connection(
                    {
                        "name": "PG Direct DDL",
                        "kind": "postgres_direct",
                        "host": "pg-primary.internal",
                        "port": 5432,
                        "database_name": "melodi_prod",
                        "username": "melodi_admin",
                        "password": "secret-dir-pwd",
                    },
                    actor="admin",
                )
                self.assertEqual(dir_code, 201)
                dir_id = dir_res["data"]["id"]

                red_res, red_code = await svc.create_connection(
                    {
                        "name": "Redis ClusterBus EU",
                        "kind": "redis",
                        "host": "redis-eu.internal",
                        "port": 6379,
                        "password": "secret-redis-pwd",
                        "extra_options": {"redis_db": 2, "redis_key_prefix": "melodi:eu:"},
                    },
                    actor="admin",
                )
                self.assertEqual(red_code, 201)
                red_id = red_res["data"]["id"]

                # 2. Tester les connexions sauvegardées (probe mocké) et vérifier la persistance du statut
                with patch.object(
                    SupervisorCenterService,
                    "_probe_postgres",
                    new=AsyncMock(return_value=(True, 7, "Connexion OK (PostgreSQL 16, 7 ms)", {"in_recovery": True})),
                ):
                    t_rep, t_code = await svc.test_saved_connection(rep_id, actor="admin")
                    self.assertEqual(t_code, 200)
                    self.assertTrue(t_rep["success"])
                    self.assertEqual(t_rep["data"]["status"], "ok")
                    self.assertEqual(t_rep["data"]["latency_ms"], 7)

                with patch.object(
                    SupervisorCenterService,
                    "_probe_redis",
                    new=AsyncMock(return_value=(True, 3, "Connexion Redis OK (v7.2, 3 ms)", {"server_version": "7.2"})),
                ):
                    t_red, tr_code = await svc.test_saved_connection(red_id, actor="admin")
                    self.assertEqual(tr_code, 200)
                    self.assertTrue(t_red["success"])
                    self.assertEqual(t_red["data"]["latency_ms"], 3)

                # 3. Associer les connexions à un profil de config puis à un cluster
                prof_res, prof_code = await svc.create_config_profile(
                    {
                        "name": "Profil Prod EU Complet",
                        "role": "prod",
                        "primary_db_connection_id": pgb_id,
                        "read_replica_connection_id": rep_id,
                        "direct_db_connection_id": dir_id,
                        "redis_connection_id": red_id,
                        "database": {"pool_size": 25},
                        "supervisor": {"heartbeat_interval_sec": 20, "num_workers": 4},
                    },
                    actor="admin",
                )
                self.assertEqual(prof_code, 201)
                prof_id = prof_res["data"]["id"]

                cls_res, cls_code = await svc.create_cluster(
                    {"name": "Cluster Prod EU", "config_profile_id": prof_id},
                    actor="admin",
                )
                self.assertEqual(cls_code, 201)
                cls_id = cls_res["data"]["id"]

                tok_res, _ = await svc.create_enrollment_token(cluster_id=cls_id, actor="admin")
                pair_res, _ = await svc.pair_instance(
                    {"enrollment_token": tok_res["data"]["token"], "name": "Prod-EU-01"},
                    client_ip="10.0.0.5",
                )
                inst_id = pair_res["data"]["instance_id"]

                # 4. Vérifier que le manifeste signé résout les 4 connexions déchiffrées
                m_res, m_code = await svc.build_signed_manifest(inst_id)
                self.assertEqual(m_code, 200)
                gc = m_res["manifest"]["group_config"]
                self.assertEqual(gc["database"]["db_host"], "pgbouncer.internal")
                self.assertEqual(gc["database"]["db_port"], "6432")
                self.assertEqual(gc["database"]["db_password"], "secret-pgb-pwd")
                self.assertTrue(gc["database"]["pgbouncer_enabled"])
                self.assertEqual(gc["database"]["pool_size"], 25)
                self.assertIn("pg-replica.internal:5432", gc["database"]["read_replica_url"])
                self.assertIn("pg-primary.internal:5432", gc["database"]["direct_url"])
                self.assertEqual(gc["cluster_sync"]["cluster_redis_host"], "redis-eu.internal")
                self.assertEqual(gc["cluster_sync"]["cluster_redis_password"], "secret-redis-pwd")
                self.assertEqual(gc["cluster_sync"]["cluster_redis_db"], "2")
                self.assertEqual(gc["cluster_sync"]["redis_key_prefix"], "melodi:eu:")

                # 5. Modifier l'hôte PgBouncer → incrémente automatiquement profil & cluster manifest_version !
                upd_res, upd_code = await svc.update_connection(
                    pgb_id,
                    {"host": "pgbouncer-new.internal", "password": "********"},
                    actor="admin",
                )
                self.assertEqual(upd_code, 200)
                m2_res, _ = await svc.build_signed_manifest(inst_id)
                self.assertEqual(m2_res["manifest"]["manifest_version"], 2)
                self.assertEqual(m2_res["manifest"]["group_config"]["database"]["db_host"], "pgbouncer-new.internal")
                self.assertEqual(m2_res["manifest"]["group_config"]["database"]["db_password"], "secret-pgb-pwd")

                await db.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
