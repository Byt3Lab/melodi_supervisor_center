from __future__ import annotations

from core.module import ApplicationModule, Perm
from modules.melodi_supervisor_center.controllers.api import SupervisorCenterAPIController
from modules.melodi_supervisor_center.controllers.web import SupervisorCenterWebController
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


class MelodiSupervisorCenterModule(ApplicationModule):
    def __init__(self):
        super().__init__(name="melodi_supervisor_center", router_name="melodi_supervisor_center")

    permissions = [
        Perm("fleet:read", description="Consulter les instances, clusters et déploiements"),
        Perm("fleet:manage", description="Enrôler, suspendre, révoquer et piloter les instances"),
        Perm("artifacts:read", description="Consulter les artefacts publiés"),
        Perm("artifacts:manage", description="Téléverser et publier des artefacts (Core, modules, langues)"),
        Perm("deployments:manage", description="Lancer des déploiements Rolling Update"),
        Perm("audit:read", description="Consulter le journal d'audit de sécurité"),
    ]

    async def run_dev_migrations(self):
        if getattr(self.app, "db", None) is not None and self.app.db.is_postgresql():
            import importlib
            from core.db.partitioning import ensure_partitioned_table_pg
            from modules.melodi_supervisor_center.config import SupervisorCenterTables
            mig_mod = importlib.import_module(
                "modules.melodi_supervisor_center.migrations.001_partition_supervisor_logs"
            )
            async with self.app.db.get_session() as session:
                await ensure_partitioned_table_pg(
                    session,
                    SupervisorCenterTables.AUDIT_LOGS,
                    mig_mod.SUPERVISOR_AUDIT_LOGS_PG_DDL,
                    index_sqls=mig_mod.SUPERVISOR_AUDIT_LOGS_PG_INDEXES,
                )
                await ensure_partitioned_table_pg(
                    session,
                    SupervisorCenterTables.DEPLOYMENT_STEPS,
                    mig_mod.SUPERVISOR_DEPLOYMENT_STEPS_PG_DDL,
                    index_sqls=mig_mod.SUPERVISOR_DEPLOYMENT_STEPS_PG_INDEXES,
                )
                mig_002 = importlib.import_module(
                    "modules.melodi_supervisor_center.migrations.002_config_profiles_telemetry_auto_enroll"
                )
                await mig_002.upgrade_pg(session)
                await session.commit()
        await self.app.db.create_all([
            SupervisorConnectionModel,
            SupervisorConfigProfileModel,
            SupervisorClusterModel,
            SupervisorInstanceModel,
            SupervisorEnrollmentTokenModel,
            SupervisorArtifactModel,
            SupervisorDeploymentModel,
            SupervisorDeploymentStepModel,
            SupervisorAuditLogModel,
        ])

    async def load(self):
        # 0. Créer les tables si absentes (idempotent)
        await self.run_dev_migrations()

        try:
            from modules.melodi_supervisor_center.config import SupervisorCenterTables
            self.register_partitioned_table(
                table_name=SupervisorCenterTables.AUDIT_LOGS,
                column="created_at",
                interval="monthly",
                precreate=3,
                create_default=True,
                retention_periods=24,
                retention_action="detach",
                description="Audit des opérations de supervision cluster",
            )
            self.register_partitioned_table(
                table_name=SupervisorCenterTables.DEPLOYMENT_STEPS,
                column="started_at",
                interval="monthly",
                precreate=3,
                create_default=True,
                retention_periods=12,
                retention_action="detach",
                description="Traces d'étapes de déploiement cluster",
            )
        except Exception:
            pass

        # 1. Routes Agent publiques (authentifiées par OTP ou signature HMAC-SHA256 + Anti-Replay)
        self.api_router.add_route("/agent/pair", SupervisorCenterAPIController.agent_pair, methods=["POST"])
        self.api_router.add_route("/agent/heartbeat", SupervisorCenterAPIController.agent_heartbeat, methods=["POST"])
        self.api_router.add_route("/agent/manifest", SupervisorCenterAPIController.agent_manifest, methods=["GET"])
        self.api_router.add_route("/agent/artifacts/<artifact_id>/download", SupervisorCenterAPIController.agent_download_artifact, methods=["GET"])
        self.api_router.add_route("/agent/report", SupervisorCenterAPIController.agent_report, methods=["POST"])

        # 2. Routes Admin SPA (JWT + RBAC)
        for router in (self.api_router, self.api_admin_router):
            router.add_route("/instances", SupervisorCenterAPIController.list_instances_api, methods=["GET"])
            router.add_route("/instances/<instance_id>/status", SupervisorCenterAPIController.set_instance_status_api, methods=["POST"])
            router.add_route("/instances/<instance_id>/schema", SupervisorCenterAPIController.update_instance_schema_api, methods=["POST"])
            router.add_route("/instances/<instance_id>/command", SupervisorCenterAPIController.queue_command_api, methods=["POST"])
            router.add_route("/clusters", SupervisorCenterAPIController.list_clusters_api, methods=["GET"])
            router.add_route("/clusters", SupervisorCenterAPIController.create_cluster_api, methods=["POST"])
            router.add_route("/clusters/<cluster_id>/schema", SupervisorCenterAPIController.update_cluster_api, methods=["POST"])
            router.add_route("/connections", SupervisorCenterAPIController.list_connections_api, methods=["GET"])
            router.add_route("/connections", SupervisorCenterAPIController.create_connection_api, methods=["POST"])
            router.add_route("/connections/test", SupervisorCenterAPIController.test_connection_payload_api, methods=["POST"])
            router.add_route("/connections/<connection_id>", SupervisorCenterAPIController.update_connection_api, methods=["POST"])
            router.add_route("/connections/<connection_id>", SupervisorCenterAPIController.delete_connection_api, methods=["DELETE"])
            router.add_route("/connections/<connection_id>/test", SupervisorCenterAPIController.test_saved_connection_api, methods=["POST"])
            router.add_route("/config-profiles", SupervisorCenterAPIController.list_config_profiles_api, methods=["GET"])
            router.add_route("/config-profiles", SupervisorCenterAPIController.create_config_profile_api, methods=["POST"])
            router.add_route("/config-profiles/<profile_id>", SupervisorCenterAPIController.update_config_profile_api, methods=["POST"])
            router.add_route("/config-profiles/<profile_id>", SupervisorCenterAPIController.delete_config_profile_api, methods=["DELETE"])
            router.add_route("/enrollment-tokens", SupervisorCenterAPIController.list_enrollment_tokens_api, methods=["GET"])
            router.add_route("/enrollment-tokens", SupervisorCenterAPIController.create_enrollment_token_api, methods=["POST"])
            router.add_route("/enrollment-tokens/<token_id>/revoke", SupervisorCenterAPIController.revoke_enrollment_token_api, methods=["POST"])
            router.add_route("/artifacts", SupervisorCenterAPIController.list_artifacts_api, methods=["GET"])
            router.add_route("/artifacts", SupervisorCenterAPIController.upload_artifact_api, methods=["POST"])
            router.add_route("/deployments", SupervisorCenterAPIController.list_deployments_api, methods=["GET"])
            router.add_route("/deployments", SupervisorCenterAPIController.start_deployment_api, methods=["POST"])
            router.add_route("/audit-logs", SupervisorCenterAPIController.list_audit_logs_api, methods=["GET"])

        # 3. Web SPA Shell
        self.admin_router.add_route("/", SupervisorCenterWebController.index, methods=["GET"])

        # 4. Navigation
        self.register_navigation(
            id="melodi_supervisor_center_root",
            label="Supervisor Center",
            icon="name=hub&fill=white",
            url="/admin/melodi_supervisor_center/",
            priority=48,
            required_permission="melodi_supervisor_center.fleet:read",
            children=[
                {"label": "Instances & Flotte", "icon": "name=dns&fill=white", "url": "/admin/melodi_supervisor_center/#/instances", "required_permission": "melodi_supervisor_center.fleet:read"},
                {"label": "Clusters & Schémas", "icon": "name=hub&fill=white", "url": "/admin/melodi_supervisor_center/#/clusters", "required_permission": "melodi_supervisor_center.fleet:read"},
                {"label": "Connexions Infra", "icon": "name=cable&fill=white", "url": "/admin/melodi_supervisor_center/#/connections", "required_permission": "melodi_supervisor_center.fleet:read"},
                {"label": "Profils Config", "icon": "name=tune&fill=white", "url": "/admin/melodi_supervisor_center/#/profiles", "required_permission": "melodi_supervisor_center.fleet:read"},
                {"label": "Artefacts (.zip)", "icon": "name=inventory_2&fill=white", "url": "/admin/melodi_supervisor_center/#/artifacts", "required_permission": "melodi_supervisor_center.artifacts:read"},
                {"label": "Déploiements & Audit", "icon": "name=shield&fill=white", "url": "/admin/melodi_supervisor_center/#/audit", "required_permission": "melodi_supervisor_center.audit:read"},
            ],
        )


module = MelodiSupervisorCenterModule()
