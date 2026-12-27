// @ts-nocheck
import { createApp } from '/static/base/melodiJS/index.js';

function startCenterApp() {
  const mountEl = document.getElementById('melodi-supervisor-center-app');
  if (!mountEl) return;
  const tplEl = document.getElementById('tpl-supervisor-center-spa');
  const templateHtml = tplEl ? tplEl.innerHTML : '<div>Template introuvable</div>';

  const hashToTab = () => {
    const h = (window.location.hash || '').replace(/^#\/?/, '').split('/')[0];
    return ['instances', 'clusters', 'connections', 'profiles', 'artifacts', 'audit'].includes(h) ? h : 'instances';
  };

  const emptyConnectionForm = () => ({
    id: null as string | null,
    name: '',
    kind: 'postgres_primary',
    description: '',
    host: '',
    port: 5432,
    database_name: '',
    username: '',
    password: '',
    extra_options: {
      redis_db: 0,
      redis_key_prefix: '',
      use_nullpool: false,
    },
  });

  const emptyProfileForm = () => ({
    id: null as string | null,
    name: '',
    role: 'general',
    description: '',
    primary_db_connection_id: '',
    read_replica_connection_id: '',
    direct_db_connection_id: '',
    redis_connection_id: '',
    database: {
      db_host: '',
      db_port: '5432',
      db_name: '',
      db_user: '',
      db_password: '',
      pgbouncer_enabled: false,
      use_nullpool: false,
      pool_size: 10,
      read_replica_url: '',
      direct_url: '',
    },
    supervisor: {
      heartbeat_interval_sec: 15,
      auto_sync: true,
      num_workers: null as number | null,
    },
  });

  // Keep native File reference outside reactive MelodiJS Proxy so FormData preserves binary payload
  let rawUploadFile: File | null = null;

  const app = createApp({
    delimiters: ['[[', ']]'],
    data() {
      return {
        activeTab: hashToTab(),
        loading: false,
        error: null as string | null,
        successMsg: null as string | null,
        instances: [] as any[],
        clusters: [] as any[],
        connections: [] as any[],
        configProfiles: [] as any[],
        artifacts: [] as any[],
        deployments: [] as any[],
        auditLogs: [] as any[],
        generatedOtp: null as any,
        newCluster: { name: '', description: '', config_profile_id: '', auto_approve_enrollment: true },
        connectionForm: emptyConnectionForm(),
        testingConn: false,
        testingConnId: null as string | null,
        connectionTestResult: null as any,
        profileForm: emptyProfileForm(),
        uploadForm: { kind: 'module', name: '', version: '', file: null as File | null },
        instancesPage: 1,
        instancesPerPage: 20,
        clustersPage: 1,
        clustersPerPage: 20,
        connectionsPage: 1,
        connectionsPerPage: 20,
        profilesPage: 1,
        profilesPerPage: 20,
        artifactsPage: 1,
        artifactsPerPage: 20,
        deploymentsPage: 1,
        deploymentsPerPage: 20,
        auditPage: 1,
        auditPerPage: 20,
      };
    },
    computed: {
      paginatedInstances(): any[] {
        const list = this.instances || [];
        const helper = (window as any).melodi?.pagination;
        if (helper && typeof helper.slice === 'function') {
          return helper.slice(list, this.instancesPage, this.instancesPerPage);
        }
        const start = (this.instancesPage - 1) * this.instancesPerPage;
        return list.slice(start, start + this.instancesPerPage);
      },
      paginatedClusters(): any[] {
        const list = this.clusters || [];
        const helper = (window as any).melodi?.pagination;
        if (helper && typeof helper.slice === 'function') {
          return helper.slice(list, this.clustersPage, this.clustersPerPage);
        }
        const start = (this.clustersPage - 1) * this.clustersPerPage;
        return list.slice(start, start + this.clustersPerPage);
      },
      paginatedConnections(): any[] {
        const list = this.connections || [];
        const helper = (window as any).melodi?.pagination;
        if (helper && typeof helper.slice === 'function') {
          return helper.slice(list, this.connectionsPage, this.connectionsPerPage);
        }
        const start = (this.connectionsPage - 1) * this.connectionsPerPage;
        return list.slice(start, start + this.connectionsPerPage);
      },
      primaryDbConnections(): any[] {
        return (this.connections || []).filter((c: any) => ['postgres_primary', 'pgbouncer'].includes(c.kind));
      },
      replicaDbConnections(): any[] {
        return (this.connections || []).filter((c: any) => ['postgres_replica', 'postgres_primary'].includes(c.kind));
      },
      directDbConnections(): any[] {
        return (this.connections || []).filter((c: any) => ['postgres_direct', 'postgres_primary'].includes(c.kind));
      },
      redisConnections(): any[] {
        return (this.connections || []).filter((c: any) => c.kind === 'redis');
      },
      paginatedProfiles(): any[] {
        const list = this.configProfiles || [];
        const helper = (window as any).melodi?.pagination;
        if (helper && typeof helper.slice === 'function') {
          return helper.slice(list, this.profilesPage, this.profilesPerPage);
        }
        const start = (this.profilesPage - 1) * this.profilesPerPage;
        return list.slice(start, start + this.profilesPerPage);
      },
      paginatedArtifacts(): any[] {
        const list = this.artifacts || [];
        const helper = (window as any).melodi?.pagination;
        if (helper && typeof helper.slice === 'function') {
          return helper.slice(list, this.artifactsPage, this.artifactsPerPage);
        }
        const start = (this.artifactsPage - 1) * this.artifactsPerPage;
        return list.slice(start, start + this.artifactsPerPage);
      },
      paginatedDeployments(): any[] {
        const list = this.deployments || [];
        const helper = (window as any).melodi?.pagination;
        if (helper && typeof helper.slice === 'function') {
          return helper.slice(list, this.deploymentsPage, this.deploymentsPerPage);
        }
        const start = (this.deploymentsPage - 1) * this.deploymentsPerPage;
        return list.slice(start, start + this.deploymentsPerPage);
      },
      paginatedAuditLogs(): any[] {
        const list = this.auditLogs || [];
        const helper = (window as any).melodi?.pagination;
        if (helper && typeof helper.slice === 'function') {
          return helper.slice(list, this.auditPage, this.auditPerPage);
        }
        const start = (this.auditPage - 1) * this.auditPerPage;
        return list.slice(start, start + this.auditPerPage);
      },
    },
    methods: {
      setTab(tab: string) {
        this.activeTab = tab;
        window.location.hash = `#/${tab}`;
      },
      onInstancesPageChange(e: CustomEvent) {
        this.instancesPage = Number(e?.detail?.page) || 1;
      },
      onInstancesPerPageChange(e: CustomEvent) {
        this.instancesPerPage = Number(e?.detail?.perPage) || 20;
        this.instancesPage = 1;
      },
      onClustersPageChange(e: CustomEvent) {
        this.clustersPage = Number(e?.detail?.page) || 1;
      },
      onClustersPerPageChange(e: CustomEvent) {
        this.clustersPerPage = Number(e?.detail?.perPage) || 20;
        this.clustersPage = 1;
      },
      onConnectionsPageChange(e: CustomEvent) {
        this.connectionsPage = Number(e?.detail?.page) || 1;
      },
      onConnectionsPerPageChange(e: CustomEvent) {
        this.connectionsPerPage = Number(e?.detail?.perPage) || 20;
        this.connectionsPage = 1;
      },
      onProfilesPageChange(e: CustomEvent) {
        this.profilesPage = Number(e?.detail?.page) || 1;
      },
      onProfilesPerPageChange(e: CustomEvent) {
        this.profilesPerPage = Number(e?.detail?.perPage) || 20;
        this.profilesPage = 1;
      },
      onArtifactsPageChange(e: CustomEvent) {
        this.artifactsPage = Number(e?.detail?.page) || 1;
      },
      onArtifactsPerPageChange(e: CustomEvent) {
        this.artifactsPerPage = Number(e?.detail?.perPage) || 20;
        this.artifactsPage = 1;
      },
      onDeploymentsPageChange(e: CustomEvent) {
        this.deploymentsPage = Number(e?.detail?.page) || 1;
      },
      onDeploymentsPerPageChange(e: CustomEvent) {
        this.deploymentsPerPage = Number(e?.detail?.perPage) || 20;
        this.deploymentsPage = 1;
      },
      onAuditPageChange(e: CustomEvent) {
        this.auditPage = Number(e?.detail?.page) || 1;
      },
      onAuditPerPageChange(e: CustomEvent) {
        this.auditPerPage = Number(e?.detail?.perPage) || 20;
        this.auditPage = 1;
      },
      async refreshAll() {
        this.loading = true;
        this.error = null;
        try {
          const [iRes, cRes, connRes, pRes, aRes, dRes, lRes] = await Promise.all([
            window.melodi.api.get('/api/melodi_supervisor_center/instances'),
            window.melodi.api.get('/api/melodi_supervisor_center/clusters'),
            window.melodi.api.get('/api/melodi_supervisor_center/connections'),
            window.melodi.api.get('/api/melodi_supervisor_center/config-profiles'),
            window.melodi.api.get('/api/melodi_supervisor_center/artifacts'),
            window.melodi.api.get('/api/melodi_supervisor_center/deployments'),
            window.melodi.api.get('/api/melodi_supervisor_center/audit-logs'),
          ]);
          this.instances = iRes?.data || [];
          this.clusters = cRes?.data || [];
          this.connections = connRes?.data || [];
          this.configProfiles = pRes?.data || [];
          this.artifacts = aRes?.data || [];
          this.deployments = dRes?.data || [];
          this.auditLogs = lRes?.data || [];
        } catch (e: any) {
          this.error = e?.message || 'Erreur lors du chargement du Supervisor Center.';
        } finally {
          this.loading = false;
        }
      },
      async generateOtp(clusterId: string | null = null, maxUses: number = 1, ttlMinutes: number = 15) {
        this.error = null;
        try {
          const res = await window.melodi.api.post('/api/melodi_supervisor_center/enrollment-tokens', {
            cluster_id: clusterId,
            ttl_minutes: ttlMinutes,
            max_uses: maxUses,
          });
          if (res?.success) {
            this.generatedOtp = res.data;
          } else {
            this.error = res?.error || 'Impossible de générer le jeton.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur génération jeton.';
        }
      },
      async copyOtp() {
        if (this.generatedOtp?.token && navigator.clipboard) {
          await navigator.clipboard.writeText(this.generatedOtp.token);
          this.successMsg = 'Jeton copié dans le presse-papiers.';
        }
      },
      async createCluster() {
        if (!this.newCluster.name.trim()) return;
        this.error = null;
        try {
          const payload = {
            ...this.newCluster,
            config_profile_id: this.newCluster.config_profile_id || null,
          };
          const res = await window.melodi.api.post('/api/melodi_supervisor_center/clusters', payload);
          if (res?.success) {
            this.newCluster = { name: '', description: '', config_profile_id: '', auto_approve_enrollment: true };
            this.successMsg = 'Cluster créé avec succès.';
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Impossible de créer le cluster.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur création cluster.';
        }
      },
      async assignClusterProfile(clusterId: string, profileId: string) {
        this.error = null;
        try {
          const res = await window.melodi.api.post(`/api/melodi_supervisor_center/clusters/${clusterId}/schema`, {
            config_profile_id: profileId || null,
          });
          if (res?.success) {
            this.successMsg = 'Profil de configuration assigné au cluster (manifeste incrémenté).';
            await this.refreshAll();
          } else {
            this.error = res?.error || "Impossible d'assigner le profil.";
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur assignation profil.';
        }
      },
      connectionNameById(id: string | null | undefined): string {
        if (!id) return '';
        const found = (this.connections || []).find((c: any) => c.id === id);
        return found ? found.name : id;
      },
      onConnectionKindChange() {
        if (this.connectionForm.kind === 'pgbouncer') this.connectionForm.port = 6432;
        else if (this.connectionForm.kind === 'redis') this.connectionForm.port = 6379;
        else this.connectionForm.port = 5432;
      },
      resetConnectionForm() {
        this.connectionForm = emptyConnectionForm();
        this.connectionTestResult = null;
      },
      editConnection(conn: any) {
        this.connectionForm = {
          id: conn.id,
          name: conn.name || '',
          kind: conn.kind || 'postgres_primary',
          description: conn.description || '',
          host: conn.host || '',
          port: conn.port || 5432,
          database_name: conn.database_name || '',
          username: conn.username || '',
          password: conn.password || '',
          extra_options: {
            redis_db: conn.extra_options?.redis_db ?? 0,
            redis_key_prefix: conn.extra_options?.redis_key_prefix || '',
            use_nullpool: Boolean(conn.extra_options?.use_nullpool),
          },
        };
        this.connectionTestResult = null;
      },
      async testConnectionForm() {
        this.testingConn = true;
        this.connectionTestResult = null;
        this.error = null;
        try {
          const res = await window.melodi.api.post('/api/melodi_supervisor_center/connections/test', this.connectionForm);
          this.connectionTestResult = res?.data || { status: res?.success ? 'ok' : 'error', message: res?.error || 'Test terminé.' };
        } catch (e: any) {
          this.connectionTestResult = { status: 'error', message: e?.data?.error || e?.message || 'Erreur lors du test.' };
        } finally {
          this.testingConn = false;
        }
      },
      async testSavedConnection(connectionId: string) {
        this.testingConnId = connectionId;
        this.error = null;
        try {
          const res = await window.melodi.api.post(`/api/melodi_supervisor_center/connections/${connectionId}/test`, {});
          if (res?.success) {
            this.successMsg = res?.data?.message || 'Test de connexion réussi.';
          } else {
            this.error = res?.error || res?.data?.message || 'Échec du test de connexion.';
          }
          await this.refreshAll();
        } catch (e: any) {
          this.error = e?.data?.error || e?.message || 'Erreur lors du test de connexion.';
        } finally {
          this.testingConnId = null;
        }
      },
      async saveConnection() {
        if (!this.connectionForm.name.trim() || !this.connectionForm.host.trim()) return;
        this.error = null;
        try {
          const url = this.connectionForm.id
            ? `/api/melodi_supervisor_center/connections/${this.connectionForm.id}`
            : '/api/melodi_supervisor_center/connections';
          const res = await window.melodi.api.post(url, this.connectionForm);
          if (res?.success) {
            this.successMsg = this.connectionForm.id
              ? 'Connexion mise à jour (profils et clusters liés notifiés).'
              : 'Connexion enregistrée.';
            this.resetConnectionForm();
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Impossible de sauvegarder la connexion.';
          }
        } catch (e: any) {
          this.error = e?.data?.error || e?.message || 'Erreur sauvegarde connexion.';
        }
      },
      async deleteConnection(connectionId: string) {
        if (!window.confirm('Supprimer cette connexion ? Elle sera détachée des profils associés.')) return;
        this.error = null;
        try {
          const res = await window.melodi.api.delete(`/api/melodi_supervisor_center/connections/${connectionId}`);
          if (res?.success) {
            this.successMsg = 'Connexion supprimée.';
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Impossible de supprimer la connexion.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur suppression connexion.';
        }
      },
      resetProfileForm() {
        this.profileForm = emptyProfileForm();
      },
      editConfigProfile(prof: any) {
        this.profileForm = {
          id: prof.id,
          name: prof.name || '',
          role: prof.role || 'general',
          description: prof.description || '',
          primary_db_connection_id: prof.primary_db_connection_id || '',
          read_replica_connection_id: prof.read_replica_connection_id || '',
          direct_db_connection_id: prof.direct_db_connection_id || '',
          redis_connection_id: prof.redis_connection_id || '',
          database: {
            db_host: prof.database?.db_host || '',
            db_port: String(prof.database?.db_port || '5432'),
            db_name: prof.database?.db_name || '',
            db_user: prof.database?.db_user || '',
            db_password: prof.database?.db_password || '',
            pgbouncer_enabled: Boolean(prof.database?.pgbouncer_enabled),
            use_nullpool: Boolean(prof.database?.use_nullpool),
            pool_size: prof.database?.pool_size ?? 10,
            read_replica_url: prof.database?.read_replica_url || '',
            direct_url: prof.database?.direct_url || '',
          },
          supervisor: {
            heartbeat_interval_sec: prof.supervisor?.heartbeat_interval_sec ?? 15,
            auto_sync: prof.supervisor?.auto_sync !== false,
            num_workers: prof.supervisor?.num_workers ?? null,
          },
        };
      },
      async saveConfigProfile() {
        if (!this.profileForm.name.trim()) return;
        this.error = null;
        try {
          const url = this.profileForm.id
            ? `/api/melodi_supervisor_center/config-profiles/${this.profileForm.id}`
            : '/api/melodi_supervisor_center/config-profiles';
          const res = await window.melodi.api.post(url, this.profileForm);
          if (res?.success) {
            this.successMsg = this.profileForm.id ? 'Profil mis à jour (clusters notifiés).' : 'Profil créé avec succès.';
            this.resetProfileForm();
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Impossible de sauvegarder le profil.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur sauvegarde profil.';
        }
      },
      async deleteConfigProfile(profileId: string) {
        if (!window.confirm('Supprimer ce profil de configuration ? Les clusters liés seront détachés.')) return;
        this.error = null;
        try {
          const res = await window.melodi.api.delete(`/api/melodi_supervisor_center/config-profiles/${profileId}`);
          if (res?.success) {
            this.successMsg = 'Profil supprimé.';
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Impossible de supprimer le profil.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur suppression profil.';
        }
      },
      async sendCommand(instanceId: string, command: string) {
        this.error = null;
        try {
          const res = await window.melodi.api.post(`/api/melodi_supervisor_center/instances/${instanceId}/command`, { command });
          if (res?.success) {
            this.successMsg = res.message || `Commande '${command}' planifiée.`;
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Échec de la commande.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur commande distante.';
        }
      },
      async setInstanceStatus(instanceId: string, status: string) {
        this.error = null;
        try {
          const res = await window.melodi.api.post(`/api/melodi_supervisor_center/instances/${instanceId}/status`, { status });
          if (res?.success) {
            this.successMsg = `Statut de l'instance mis à jour (${status}).`;
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Échec de la mise à jour du statut.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur mise à jour statut.';
        }
      },
      onFileChange(ev: any) {
        const f = ev?.target?.files?.[0] || null;
        rawUploadFile = f;
        this.uploadForm.file = f ? f.name : null;
      },
      async uploadArtifact() {
        if (!rawUploadFile) return;
        this.error = null;
        try {
          const fd = new FormData();
          fd.append('file', rawUploadFile, rawUploadFile.name);
          fd.append('kind', this.uploadForm.kind);
          if (this.uploadForm.name) fd.append('name', this.uploadForm.name);
          if (this.uploadForm.version) fd.append('version', this.uploadForm.version);
          const res = await window.melodi.api.upload('/api/melodi_supervisor_center/artifacts', fd);
          if (res?.success) {
            rawUploadFile = null;
            this.uploadForm = { kind: 'module', name: '', version: '', file: null };
            this.successMsg = 'Artefact publié et vérifié (SHA-256).';
            await this.refreshAll();
          } else {
            this.error = res?.error || "Échec de l'upload de l'artefact.";
          }
        } catch (e: any) {
          this.error = e?.data?.error || e?.message || 'Erreur upload artefact.';
        }
      },
      async startRollingDeployment(clusterId: string) {
        this.error = null;
        try {
          const res = await window.melodi.api.post('/api/melodi_supervisor_center/deployments', { cluster_id: clusterId });
          if (res?.success) {
            this.successMsg = 'Déploiement Rolling Update démarré.';
            this.setTab('audit');
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Impossible de lancer le déploiement.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur lancement déploiement.';
        }
      },
    },
    async mounted() {
      window.addEventListener('hashchange', () => {
        this.activeTab = hashToTab();
      });
      await this.refreshAll();
    },
    template: templateHtml,
  });

  app.mount('#melodi-supervisor-center-app');
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', startCenterApp);
} else {
  startCenterApp();
}
