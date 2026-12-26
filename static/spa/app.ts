// @ts-nocheck
import { createApp } from '/static/base/melodiJS/index.js';

function startCenterApp() {
  const mountEl = document.getElementById('melodi-supervisor-center-app');
  if (!mountEl) return;
  const tplEl = document.getElementById('tpl-supervisor-center-spa');
  const templateHtml = tplEl ? tplEl.innerHTML : '<div>Template introuvable</div>';

  const hashToTab = () => {
    const h = (window.location.hash || '').replace(/^#\/?/, '').split('/')[0];
    return ['instances', 'clusters', 'artifacts', 'audit'].includes(h) ? h : 'instances';
  };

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
        artifacts: [] as any[],
        deployments: [] as any[],
        auditLogs: [] as any[],
        generatedOtp: null as any,
        newCluster: { name: '', description: '' },
        uploadForm: { kind: 'module', name: '', version: '', file: null as File | null },
        instancesPage: 1,
        instancesPerPage: 20,
        clustersPage: 1,
        clustersPerPage: 20,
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
          const [iRes, cRes, aRes, dRes, lRes] = await Promise.all([
            window.melodi.api.get('/api/melodi_supervisor_center/instances'),
            window.melodi.api.get('/api/melodi_supervisor_center/clusters'),
            window.melodi.api.get('/api/melodi_supervisor_center/artifacts'),
            window.melodi.api.get('/api/melodi_supervisor_center/deployments'),
            window.melodi.api.get('/api/melodi_supervisor_center/audit-logs'),
          ]);
          this.instances = iRes?.data || [];
          this.clusters = cRes?.data || [];
          this.artifacts = aRes?.data || [];
          this.deployments = dRes?.data || [];
          this.auditLogs = lRes?.data || [];
        } catch (e: any) {
          this.error = e?.message || 'Erreur lors du chargement du Supervisor Center.';
        } finally {
          this.loading = false;
        }
      },
      async generateOtp(clusterId: string | null = null) {
        this.error = null;
        try {
          const res = await window.melodi.api.post('/api/melodi_supervisor_center/enrollment-tokens', {
            cluster_id: clusterId,
            ttl_minutes: 15,
          });
          if (res?.success) {
            this.generatedOtp = res.data;
          } else {
            this.error = res?.error || 'Impossible de générer le jeton OTP.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur génération OTP.';
        }
      },
      async copyOtp() {
        if (this.generatedOtp?.token && navigator.clipboard) {
          await navigator.clipboard.writeText(this.generatedOtp.token);
          this.successMsg = 'Jeton OTP copié dans le presse-papiers.';
        }
      },
      async createCluster() {
        if (!this.newCluster.name.trim()) return;
        this.error = null;
        try {
          const res = await window.melodi.api.post('/api/melodi_supervisor_center/clusters', this.newCluster);
          if (res?.success) {
            this.newCluster = { name: '', description: '' };
            this.successMsg = 'Cluster créé avec succès.';
            await this.refreshAll();
          } else {
            this.error = res?.error || 'Impossible de créer le cluster.';
          }
        } catch (e: any) {
          this.error = e?.message || 'Erreur création cluster.';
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
