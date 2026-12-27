from core import get_prefix_table
from core.db.base_module_tables import BaseModuleTables

MODULE_NAME = "melodi_supervisor_center"
PREFIX_TABLE = get_prefix_table(MODULE_NAME)


class SupervisorCenterTables(BaseModuleTables):
    CONNECTIONS = f"{PREFIX_TABLE}connections"
    CONFIG_PROFILES = f"{PREFIX_TABLE}config_profiles"
    CLUSTERS = f"{PREFIX_TABLE}clusters"
    INSTANCES = f"{PREFIX_TABLE}instances"
    ENROLLMENT_TOKENS = f"{PREFIX_TABLE}enrollment_tokens"
    ARTIFACTS = f"{PREFIX_TABLE}artifacts"
    DEPLOYMENTS = f"{PREFIX_TABLE}deployments"
    DEPLOYMENT_STEPS = f"{PREFIX_TABLE}deployment_steps"
    AUDIT_LOGS = f"{PREFIX_TABLE}audit_logs"
