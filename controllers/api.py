from __future__ import annotations

import os
from quart import request as quart_request, send_file

from core.routing import Request, Response
from core.routing.decorator import require_permission
from modules.melodi_supervisor_center.services.center_service import SupervisorCenterService


def _get_actor(request: Request) -> str:
    user = getattr(request, "user", None) or {}
    if isinstance(user, dict):
        return str(user.get("username") or user.get("email") or user.get("id") or "admin")
    return str(getattr(user, "username", None) or getattr(user, "email", None) or "admin")


async def _get_raw_body() -> bytes:
    try:
        return await quart_request.get_data(cache=True)
    except Exception:
        return b""


class SupervisorCenterAPIController:
    # ── Agent Endpoints (OTP / HMAC-SHA256 strict) ──

    @staticmethod
    async def agent_pair(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        data = request.json or {}
        client_ip = getattr(quart_request, "remote_addr", None)
        res, code = await svc.pair_instance(data, client_ip=client_ip)
        return response.render_json(res, status_code=code)

    @staticmethod
    async def _auth_agent(request: Request, *, allow_pending: bool = False):
        svc = SupervisorCenterService(request.module)
        headers = quart_request.headers
        body_bytes = await _get_raw_body()
        inst, msg, code = await svc.authenticate_agent_request(
            instance_id=headers.get("X-Supervisor-Instance-Id", ""),
            api_key=headers.get("X-Supervisor-Api-Key", ""),
            method=quart_request.method,
            path=quart_request.path,
            timestamp=headers.get("X-Supervisor-Timestamp", ""),
            nonce=headers.get("X-Supervisor-Nonce", ""),
            signature=headers.get("X-Supervisor-Signature", ""),
            body_bytes=body_bytes,
            client_ip=getattr(quart_request, "remote_addr", None),
            allow_pending=allow_pending,
        )
        return svc, inst, msg, code

    @staticmethod
    async def agent_heartbeat(request: Request, response: Response):
        svc, inst, msg, code = await SupervisorCenterAPIController._auth_agent(request, allow_pending=True)
        if not inst:
            return response.render_json({"success": False, "error": msg}, status_code=code)
        res, st = await svc.process_heartbeat(inst.id, request.json or {}, client_ip=getattr(quart_request, "remote_addr", None))
        return response.render_json(res, status_code=st)

    @staticmethod
    async def agent_manifest(request: Request, response: Response):
        svc, inst, msg, code = await SupervisorCenterAPIController._auth_agent(request)
        if not inst:
            return response.render_json({"success": False, "error": msg}, status_code=code)
        res, st = await svc.build_signed_manifest(inst.id)
        return response.render_json(res, status_code=st)

    @staticmethod
    async def agent_download_artifact(request: Request, response: Response):
        svc, inst, msg, code = await SupervisorCenterAPIController._auth_agent(request)
        if not inst:
            return response.render_json({"success": False, "error": msg}, status_code=code)

        artifact_id = request.params.get("artifact_id")
        art = await svc.get_artifact(artifact_id)
        if not art or not os.path.isfile(art.storage_path):
            return response.render_json({"success": False, "error": "Artefact introuvable."}, status_code=404)

        resp = await send_file(art.storage_path, as_attachment=True, attachment_filename=art.filename)
        resp.headers["X-Artifact-SHA256"] = art.sha256
        return resp

    @staticmethod
    async def agent_report(request: Request, response: Response):
        svc, inst, msg, code = await SupervisorCenterAPIController._auth_agent(request)
        if not inst:
            return response.render_json({"success": False, "error": msg}, status_code=code)
        res, st = await svc.process_agent_report(inst.id, request.json or {})
        return response.render_json(res, status_code=st)

    # ── Admin Endpoints (JWT + RBAC) ──

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:read")
    async def list_instances_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        return response.render_json({"success": True, "data": await svc.list_instances()})

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def set_instance_status_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        instance_id = request.params.get("instance_id")
        status = (request.json or {}).get("status")
        res, code = await svc.update_instance_status(instance_id, status, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def update_instance_schema_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        instance_id = request.params.get("instance_id")
        res, code = await svc.update_instance_schema(instance_id, request.json or {}, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def queue_command_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        instance_id = request.params.get("instance_id")
        cmd = (request.json or {}).get("command")
        res, code = await svc.queue_instance_command(instance_id, cmd, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:read")
    async def list_clusters_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        return response.render_json({"success": True, "data": await svc.list_clusters()})

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def create_cluster_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        res, code = await svc.create_cluster(request.json or {}, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def update_cluster_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        cluster_id = request.params.get("cluster_id")
        res, code = await svc.update_cluster_schema(cluster_id, request.json or {}, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:read")
    async def list_connections_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        kind = (request.query or {}).get("kind")
        return response.render_json({"success": True, "data": await svc.list_connections(kind=kind)})

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def create_connection_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        res, code = await svc.create_connection(request.json or {}, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def update_connection_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        connection_id = request.params.get("connection_id")
        res, code = await svc.update_connection(connection_id, request.json or {}, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def delete_connection_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        connection_id = request.params.get("connection_id")
        res, code = await svc.delete_connection(connection_id, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def test_connection_payload_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        res, code = await svc.test_connection_payload(request.json or {}, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def test_saved_connection_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        connection_id = request.params.get("connection_id")
        res, code = await svc.test_saved_connection(connection_id, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:read")
    async def list_config_profiles_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        return response.render_json({"success": True, "data": await svc.list_config_profiles()})

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def create_config_profile_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        res, code = await svc.create_config_profile(request.json or {}, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def update_config_profile_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        profile_id = request.params.get("profile_id")
        res, code = await svc.update_config_profile(profile_id, request.json or {}, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def delete_config_profile_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        profile_id = request.params.get("profile_id")
        res, code = await svc.delete_config_profile(profile_id, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:read")
    async def list_enrollment_tokens_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        return response.render_json({"success": True, "data": await svc.list_enrollment_tokens()})

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def revoke_enrollment_token_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        token_id = request.params.get("token_id")
        res, code = await svc.revoke_enrollment_token(token_id, actor=_get_actor(request))
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:manage")
    async def create_enrollment_token_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        body = request.json or {}
        raw_max = body.get("max_uses", 1)
        max_uses = None if raw_max in (None, "", 0, "0") else int(raw_max)
        res, code = await svc.create_enrollment_token(
            cluster_id=body.get("cluster_id"),
            label=body.get("label"),
            ttl_minutes=int(body.get("ttl_minutes", 15)),
            max_uses=max_uses,
            actor=_get_actor(request),
        )
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.artifacts:read")
    async def list_artifacts_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        return response.render_json({"success": True, "data": await svc.list_artifacts()})

    @staticmethod
    @require_permission("melodi_supervisor_center.artifacts:manage")
    async def upload_artifact_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        files = request.files or {}
        form = request.form or {}
        res, code = await svc.save_artifact_from_upload(
            files.get("file"),
            kind=str(form.get("kind") or "module").strip().lower(),
            name=form.get("name"),
            version=form.get("version"),
            actor=_get_actor(request),
        )
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.deployments:manage")
    async def start_deployment_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        body = request.json or {}
        res, code = await svc.start_rolling_deployment(
            cluster_id=body.get("cluster_id"),
            instance_id=body.get("instance_id"),
            actor=_get_actor(request),
        )
        return response.render_json(res, status_code=code)

    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:read")
    async def list_deployments_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        return response.render_json({"success": True, "data": await svc.list_deployments()})

    @staticmethod
    @require_permission("melodi_supervisor_center.audit:read")
    async def list_audit_logs_api(request: Request, response: Response):
        svc = SupervisorCenterService(request.module)
        return response.render_json({"success": True, "data": await svc.list_audit_logs()})
