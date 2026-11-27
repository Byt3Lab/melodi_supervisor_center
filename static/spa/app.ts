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
      };
    },
    methods: {
      setTab(tab: string) {
        this.activeTab = tab;
        window.location.hash = `#/${tab}`;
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
