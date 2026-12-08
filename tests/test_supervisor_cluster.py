import asyncio
import json
import os
import tempfile
import time
import unittest
import zipfile
from unittest.mock import AsyncMock, MagicMock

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

                # 3. Local server mode must be rejected
                loc_res, loc_code = await svc.pair_instance(
                    {"enrollment_token": raw_otp, "name": "POS-1", "server_mode": "local"}, client_ip="127.0.0.1"
                )
                self.assertEqual(loc_code, 400)

                # 4. Pair central instance succeeds
                p_res, p_code = await svc.pair_instance(
                    {"enrollment_token": raw_otp, "name": "Central-1", "server_mode": "central", "boot_ts": "1000"},
                    client_ip="10.0.0.1",
                )
                self.assertEqual(p_code, 201)
                inst_id = p_res["data"]["instance_id"]
                api_key = p_res["data"]["api_key"]
                shared_secret = p_res["data"]["shared_secret"]

                # 5. Reusing OTP must fail
                p2_res, p2_code = await svc.pair_instance(
                    {"enrollment_token": raw_otp, "name": "Central-2", "server_mode": "central"}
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


if __name__ == "__main__":
    unittest.main()
