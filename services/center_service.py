"""Façade publique du service central ``SupervisorCenterService`` (``melodi_supervisor_center``)."""

from __future__ import annotations

from .center_sections.common import *  # noqa: F401,F403
from .center_sections import (
    SupervisorConnectionsMixin,
    SupervisorConfigProfilesMixin,
    SupervisorClustersAgentsMixin,
    SupervisorArtifactsDeploymentsMixin,
)


class SupervisorCenterService(
    SupervisorConnectionsMixin,
    SupervisorConfigProfilesMixin,
    SupervisorClustersAgentsMixin,
    SupervisorArtifactsDeploymentsMixin,
    Service,
):
    """Façade publique du service central ``SupervisorCenterService`` (``melodi_supervisor_center``)."""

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

