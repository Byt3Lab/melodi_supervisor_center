"""Gestion des artefacts, instances, commandes, déploiements progressifs et audit."""

from __future__ import annotations

from .common import *  # noqa: F401,F403


class SupervisorArtifactsDeploymentsMixin:
    """Gestion des artefacts, instances, commandes, déploiements progressifs et audit."""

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

    async def list_instances(self) -> list[dict[str, Any]]:
        async with self.app.db.get_session() as session:
            res = await session.execute(select(SupervisorInstanceModel).order_by(desc(SupervisorInstanceModel.created_at)))
            return [self._serialize_instance(i) for i in res.scalars().all()]

    async def update_instance_status(
        self, instance_id: str, new_status: str, actor: str | None = None
    ) -> tuple[dict[str, Any], int]:
        if new_status not in ("pending_approval", "active", "suspended", "revoked"):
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

    @staticmethod
    def _serialize_cluster(c: SupervisorClusterModel) -> dict[str, Any]:
        return {
            "id": c.id,
            "name": c.name,
            "slug": c.slug,
            "description": c.description or "",
            "role": getattr(c, "role", None),
            "config_profile_id": getattr(c, "config_profile_id", None),
            "auto_approve_enrollment": bool(getattr(c, "auto_approve_enrollment", True)),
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
        try:
            telemetry = json.loads(getattr(i, "telemetry_json", None) or "{}")
        except Exception:
            telemetry = {}
        return {
            "id": i.id,
            "cluster_id": i.cluster_id,
            "name": i.name,
            "hostname": i.hostname,
            "ip_address": i.ip_address,
            "node_fingerprint": getattr(i, "node_fingerprint", None),
            "status": i.status,
            "online": online,
            "server_mode": i.server_mode,
            "boot_id": i.boot_id,
            "boot_ts": i.boot_ts,
            "core_version": i.core_version,
            "is_docker": bool(i.is_docker),
            "master_pid": getattr(i, "master_pid", None),
            "process_count": getattr(i, "process_count", None),
            "memory_used_mb": getattr(i, "memory_used_mb", None),
            "memory_total_mb": getattr(i, "memory_total_mb", None),
            "cpu_percent": getattr(i, "cpu_percent", None),
            "telemetry": telemetry,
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

