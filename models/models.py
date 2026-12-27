from __future__ import annotations

from datetime import datetime
from sqlalchemy import Column, String, Text, Integer, Float, Boolean, DateTime
from core.orm.model import BaseModel
from modules.melodi_supervisor_center.config import SupervisorCenterTables


class SupervisorConnectionModel(BaseModel):
    """Connexion d'infrastructure centralisée (PostgreSQL, PgBouncer, Read Replica, Redis)."""

    __tablename__ = SupervisorCenterTables.CONNECTIONS

    id = Column(String(64), primary_key=True)
    name = Column(String(160), nullable=False)
    slug = Column(String(120), nullable=False, unique=True)
    kind = Column(String(32), nullable=False)  # postgres_primary | pgbouncer | postgres_replica | postgres_direct | redis
    description = Column(Text, nullable=True)
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False, default=5432)
    database_name = Column(String(160), nullable=True)
    username = Column(String(160), nullable=True)
    password_enc = Column(Text, nullable=True)  # Chiffré Fernet
    extra_options_enc = Column(Text, nullable=True)  # JSON chiffré Fernet (sslmode, redis_db, channel, prefix, use_nullpool...)
    last_test_status = Column(String(32), nullable=False, default="untested")  # untested | ok | error
    last_test_latency_ms = Column(Integer, nullable=True)
    last_test_message = Column(Text, nullable=True)
    last_tested_at = Column(DateTime, nullable=True)
    created_by = Column(String(120), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow)


class SupervisorConfigProfileModel(BaseModel):
    """Profil de configuration réutilisable assignable à un ou plusieurs clusters (Group Config)."""

    __tablename__ = SupervisorCenterTables.CONFIG_PROFILES

    id = Column(String(64), primary_key=True)
    name = Column(String(160), nullable=False)
    slug = Column(String(120), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    role = Column(String(64), nullable=False, default="general")  # general | web | worker | api | staging | prod
    primary_db_connection_id = Column(String(64), nullable=True)
    read_replica_connection_id = Column(String(64), nullable=True)
    direct_db_connection_id = Column(String(64), nullable=True)
    redis_connection_id = Column(String(64), nullable=True)
    database_config_enc = Column(Text, nullable=True)  # JSON chiffré Fernet (db_host, pgbouncer, read_replica, pool...)
    cluster_sync_config_enc = Column(Text, nullable=True)  # JSON chiffré Fernet (Redis / ClusterBus)
    supervisor_config_json = Column(Text, nullable=False, default="{}")  # heartbeat_interval_sec, telemetry_enabled, auto_sync, num_workers
    modules_schema_json = Column(Text, nullable=False, default="[]")
    version = Column(Integer, nullable=False, default=1)
    created_by = Column(String(120), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow)


class SupervisorClusterModel(BaseModel):
    __tablename__ = SupervisorCenterTables.CLUSTERS

    id = Column(String(64), primary_key=True)
    name = Column(String(160), nullable=False)
    slug = Column(String(120), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    role = Column(String(64), nullable=True)
    config_profile_id = Column(String(64), nullable=True)
    auto_approve_enrollment = Column(Boolean, nullable=False, default=True)
    target_core_version = Column(String(64), nullable=True)
    target_core_artifact_id = Column(String(64), nullable=True)
    modules_schema_json = Column(Text, nullable=False, default="[]")
    languages_schema_json = Column(Text, nullable=False, default="[]")
    cluster_sync_config_json = Column(Text, nullable=True)
    manifest_version = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow)


class SupervisorInstanceModel(BaseModel):
    __tablename__ = SupervisorCenterTables.INSTANCES

    id = Column(String(64), primary_key=True)
    cluster_id = Column(String(64), nullable=True)
    name = Column(String(160), nullable=False)
    hostname = Column(String(255), nullable=True)
    ip_address = Column(String(64), nullable=True)
    node_fingerprint = Column(String(128), nullable=True)
    api_key_hash = Column(String(128), nullable=False)
    secret_encrypted = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, default="active")  # pending_approval | active | suspended | revoked
    server_mode = Column(String(32), nullable=False, default="central")
    boot_id = Column(String(128), nullable=True)
    boot_ts = Column(String(32), nullable=True)
    core_version = Column(String(64), nullable=True)
    is_docker = Column(Boolean, nullable=False, default=False)
    master_pid = Column(Integer, nullable=True)
    process_count = Column(Integer, nullable=True)
    memory_used_mb = Column(Integer, nullable=True)
    memory_total_mb = Column(Integer, nullable=True)
    cpu_percent = Column(Float, nullable=True)
    telemetry_json = Column(Text, nullable=False, default="{}")
    inventory_json = Column(Text, nullable=False, default="{}")
    target_core_version = Column(String(64), nullable=True)
    target_core_artifact_id = Column(String(64), nullable=True)
    modules_schema_json = Column(Text, nullable=True)
    languages_schema_json = Column(Text, nullable=True)
    manifest_version = Column(Integer, nullable=False, default=1)
    synced_manifest_version = Column(Integer, nullable=False, default=0)
    pending_command = Column(String(64), nullable=True)  # sync | restart | soft_reload
    last_heartbeat_at = Column(DateTime, nullable=True)
    last_sync_status = Column(String(32), nullable=True)  # ok | syncing | error
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow)


class SupervisorEnrollmentTokenModel(BaseModel):
    __tablename__ = SupervisorCenterTables.ENROLLMENT_TOKENS

    id = Column(String(64), primary_key=True)
    cluster_id = Column(String(64), nullable=True)
    label = Column(String(160), nullable=True)
    token_hash = Column(String(128), nullable=False, unique=True)
    max_uses = Column(Integer, nullable=True, default=1)  # None = illimité, 1 = OTP unique, N = multi-usage
    uses_count = Column(Integer, nullable=False, default=0)
    expires_at = Column(DateTime, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    used_at = Column(DateTime, nullable=True)
    used_by_instance_id = Column(String(64), nullable=True)
    created_by = Column(String(120), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class SupervisorArtifactModel(BaseModel):
    __tablename__ = SupervisorCenterTables.ARTIFACTS

    id = Column(String(64), primary_key=True)
    kind = Column(String(32), nullable=False)  # module | core | language
    name = Column(String(160), nullable=False)
    version = Column(String(64), nullable=False)
    sha256 = Column(String(64), nullable=False)
    size_bytes = Column(Integer, nullable=False, default=0)
    filename = Column(String(255), nullable=False)
    storage_path = Column(Text, nullable=False)
    metadata_json = Column(Text, nullable=False, default="{}")
    created_by = Column(String(120), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class SupervisorDeploymentModel(BaseModel):
    __tablename__ = SupervisorCenterTables.DEPLOYMENTS

    id = Column(String(64), primary_key=True)
    cluster_id = Column(String(64), nullable=True)
    target_instance_id = Column(String(64), nullable=True)
    manifest_version = Column(Integer, nullable=False, default=1)
    strategy = Column(String(32), nullable=False, default="rolling")  # rolling | immediate
    status = Column(String(32), nullable=False, default="pending")  # pending | running | completed | halted | failed
    circuit_breaker_triggered = Column(Boolean, nullable=False, default=False)
    summary = Column(Text, nullable=True)
    created_by = Column(String(120), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow)


class SupervisorDeploymentStepModel(BaseModel):
    __tablename__ = SupervisorCenterTables.DEPLOYMENT_STEPS

    id = Column(String(64), primary_key=True)
    deployment_id = Column(String(64), nullable=False)
    instance_id = Column(String(64), nullable=False)
    step_order = Column(Integer, nullable=False, default=0)
    previous_boot_ts = Column(String(32), nullable=True)
    new_boot_ts = Column(String(32), nullable=True)
    status = Column(String(32), nullable=False, default="pending")  # pending | dispatched | succeeded | failed | skipped
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    finished_at = Column(DateTime, nullable=True)


class SupervisorAuditLogModel(BaseModel):
    __tablename__ = SupervisorCenterTables.AUDIT_LOGS

    id = Column(String(64), primary_key=True)
    actor = Column(String(120), nullable=True)
    instance_id = Column(String(64), nullable=True)
    action = Column(String(120), nullable=False)
    status = Column(String(32), nullable=False, default="ok")
    ip_address = Column(String(64), nullable=True)
    details_json = Column(Text, nullable=False, default="{}")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
