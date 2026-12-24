from __future__ import annotations

from core.db.partitioning import ensure_partitioned_table_pg, is_postgresql_session
from modules.melodi_supervisor_center.config import SupervisorCenterTables

SUPERVISOR_AUDIT_LOGS_PG_DDL = """
CREATE TABLE IF NOT EXISTS {schema}.{table} (
    id VARCHAR(64) NOT NULL,
    actor VARCHAR(120),
    instance_id VARCHAR(64),
    action VARCHAR(120) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'ok',
    ip_address VARCHAR(64),
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at)
"""

SUPERVISOR_AUDIT_LOGS_PG_INDEXES = [
    "CREATE INDEX IF NOT EXISTS ix_{table}_created_at ON {schema}.{table} (created_at)",
    "CREATE INDEX IF NOT EXISTS ix_{table}_instance_id ON {schema}.{table} (instance_id)",
]

SUPERVISOR_DEPLOYMENT_STEPS_PG_DDL = """
CREATE TABLE IF NOT EXISTS {schema}.{table} (
    id VARCHAR(64) NOT NULL,
    deployment_id VARCHAR(64) NOT NULL,
    instance_id VARCHAR(64) NOT NULL,
    step_order INTEGER NOT NULL DEFAULT 0,
    previous_boot_ts VARCHAR(32),
    new_boot_ts VARCHAR(32),
    status VARCHAR(32) NOT NULL DEFAULT 'pending',
    error_message TEXT,
    started_at TIMESTAMP NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMP,
    PRIMARY KEY (id, started_at)
) PARTITION BY RANGE (started_at)
"""

SUPERVISOR_DEPLOYMENT_STEPS_PG_INDEXES = [
    "CREATE INDEX IF NOT EXISTS ix_{table}_deployment_id ON {schema}.{table} (deployment_id)",
    "CREATE INDEX IF NOT EXISTS ix_{table}_started_at ON {schema}.{table} (started_at)",
]


async def migrate(options: dict) -> bool:
    migration = options.get("migration")
    session = getattr(migration, "current_session", None)
    if not is_postgresql_session(session):
        return True
    await ensure_partitioned_table_pg(
        session,
        SupervisorCenterTables.AUDIT_LOGS,
        SUPERVISOR_AUDIT_LOGS_PG_DDL,
        index_sqls=SUPERVISOR_AUDIT_LOGS_PG_INDEXES,
    )
    await ensure_partitioned_table_pg(
        session,
        SupervisorCenterTables.DEPLOYMENT_STEPS,
        SUPERVISOR_DEPLOYMENT_STEPS_PG_DDL,
        index_sqls=SUPERVISOR_DEPLOYMENT_STEPS_PG_INDEXES,
    )
    return True
