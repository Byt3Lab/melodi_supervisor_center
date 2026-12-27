"""Migration 002 : Profils de configuration de groupe, télémétrie maître et jetons multi-usage.

Idempotente et compatible PostgreSQL (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`).
"""

from __future__ import annotations

from sqlalchemy import text
from modules.melodi_supervisor_center.config import SupervisorCenterTables


async def upgrade_pg(session) -> None:
    """Applique les ajouts de schéma de manière idempotente sur PostgreSQL."""
    t_connections = SupervisorCenterTables.CONNECTIONS
    t_profiles = SupervisorCenterTables.CONFIG_PROFILES
    t_clusters = SupervisorCenterTables.CLUSTERS
    t_instances = SupervisorCenterTables.INSTANCES
    t_tokens = SupervisorCenterTables.ENROLLMENT_TOKENS

    statements = [
        f"""
        CREATE TABLE IF NOT EXISTS {t_connections} (
            id VARCHAR(64) PRIMARY KEY,
            name VARCHAR(160) NOT NULL,
            slug VARCHAR(120) NOT NULL UNIQUE,
            kind VARCHAR(32) NOT NULL,
            description TEXT,
            host VARCHAR(255) NOT NULL,
            port INTEGER NOT NULL DEFAULT 5432,
            database_name VARCHAR(160),
            username VARCHAR(160),
            password_enc TEXT,
            extra_options_enc TEXT,
            last_test_status VARCHAR(32) NOT NULL DEFAULT 'untested',
            last_test_latency_ms INTEGER,
            last_test_message TEXT,
            last_tested_at TIMESTAMP,
            created_by VARCHAR(120),
            created_at TIMESTAMP DEFAULT NOW(),
            updated_at TIMESTAMP DEFAULT NOW()
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {t_profiles} (
            id VARCHAR(64) PRIMARY KEY,
            name VARCHAR(160) NOT NULL,
            slug VARCHAR(120) NOT NULL UNIQUE,
            description TEXT,
            role VARCHAR(64) NOT NULL DEFAULT 'general',
            primary_db_connection_id VARCHAR(64),
            read_replica_connection_id VARCHAR(64),
            direct_db_connection_id VARCHAR(64),
            redis_connection_id VARCHAR(64),
            database_config_enc TEXT,
            cluster_sync_config_enc TEXT,
            supervisor_config_json TEXT NOT NULL DEFAULT '{{}}',
            modules_schema_json TEXT NOT NULL DEFAULT '[]',
            version INTEGER NOT NULL DEFAULT 1,
            created_by VARCHAR(120),
            created_at TIMESTAMP DEFAULT NOW(),
            updated_at TIMESTAMP DEFAULT NOW()
        )
        """,
        f"ALTER TABLE {t_profiles} ADD COLUMN IF NOT EXISTS primary_db_connection_id VARCHAR(64)",
        f"ALTER TABLE {t_profiles} ADD COLUMN IF NOT EXISTS read_replica_connection_id VARCHAR(64)",
        f"ALTER TABLE {t_profiles} ADD COLUMN IF NOT EXISTS direct_db_connection_id VARCHAR(64)",
        f"ALTER TABLE {t_profiles} ADD COLUMN IF NOT EXISTS redis_connection_id VARCHAR(64)",
        f"ALTER TABLE {t_clusters} ADD COLUMN IF NOT EXISTS role VARCHAR(64)",
        f"ALTER TABLE {t_clusters} ADD COLUMN IF NOT EXISTS config_profile_id VARCHAR(64)",
        f"ALTER TABLE {t_clusters} ADD COLUMN IF NOT EXISTS auto_approve_enrollment BOOLEAN NOT NULL DEFAULT TRUE",
        f"ALTER TABLE {t_instances} ADD COLUMN IF NOT EXISTS node_fingerprint VARCHAR(128)",
        f"ALTER TABLE {t_instances} ADD COLUMN IF NOT EXISTS master_pid INTEGER",
        f"ALTER TABLE {t_instances} ADD COLUMN IF NOT EXISTS process_count INTEGER",
        f"ALTER TABLE {t_instances} ADD COLUMN IF NOT EXISTS memory_used_mb INTEGER",
        f"ALTER TABLE {t_instances} ADD COLUMN IF NOT EXISTS memory_total_mb INTEGER",
        f"ALTER TABLE {t_instances} ADD COLUMN IF NOT EXISTS cpu_percent DOUBLE PRECISION",
        f"ALTER TABLE {t_instances} ADD COLUMN IF NOT EXISTS telemetry_json TEXT NOT NULL DEFAULT '{{}}'",
        f"ALTER TABLE {t_tokens} ADD COLUMN IF NOT EXISTS max_uses INTEGER DEFAULT 1",
        f"ALTER TABLE {t_tokens} ADD COLUMN IF NOT EXISTS uses_count INTEGER NOT NULL DEFAULT 0",
        f"ALTER TABLE {t_tokens} ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMP",
        f"CREATE INDEX IF NOT EXISTS idx_{t_instances}_fingerprint ON {t_instances} (node_fingerprint)",
        f"CREATE INDEX IF NOT EXISTS idx_{t_clusters}_profile ON {t_clusters} (config_profile_id)",
    ]

    for sql in statements:
        await session.execute(text(sql))
