/* ============================================================
   AI Governance Gateway — Main Application (Alpine.js component)
   ============================================================ */
document.addEventListener('alpine:init', () => {

  // ── i18n store ─────────────────────────────────────────────
  const MESSAGES = window.GW_MESSAGES || { en: {}, cs: {} };

  Alpine.store('i18n', {
    lang: localStorage.getItem('gateway_lang') || (navigator.language?.startsWith('cs') ? 'cs' : 'en'),
    messages: MESSAGES,
    t(key) { return this.messages[this.lang]?.[key] ?? key; },
    setLang(lang) { this.lang = lang; localStorage.setItem('gateway_lang', lang); },
  });

  // ── Model pricing (per 1M tokens) ─────────────────────────
  const PRICING = {
    'claude-sonnet-4-6':  { in: 3, out: 15 },
    'claude-opus-4-6':    { in: 15, out: 75 },
    'claude-haiku-4-5':   { in: 0.8, out: 4 },
    'gpt-5':              { in: 10, out: 30 },
    'gpt-4o':             { in: 2.5, out: 10 },
    'gpt-4o-mini':        { in: 0.15, out: 0.6 },
    'gemini-2.5-pro':     { in: 1.25, out: 10 },
  };

  function modelPrice(model) { return PRICING[model] || { in: 1, out: 5 }; }

  // ── Gateway component ──────────────────────────────────────
  Alpine.data('gateway', () => ({
    // Auth
    loggedIn: false,
    currentUser: null,
    viewAsUser: false,

    // UI
    tab: 'dashboard',
    theme: localStorage.getItem('gateway_theme') || 'light',
    lang: Alpine.store('i18n').lang,
    sidebarCollapsed: localStorage.getItem('sidebar_collapsed') === 'true',
    dragOver: false,
    pgHistoryCollapsed: false,
    helpDetail: null,

    // Health
    health: {},
    healthLoading: true,
    healthError: null,
    gatewayInfo: { version: null, environment: null },

    // Models
    models: [],
    modelsLoading: false,
    selectedProvider: '',
    selectedModel: '',

    // Playground
    convos: { list: [], loading: false, activeId: null },
    prompt: '',
    conversation: [],
    loading: false,
    attachedFiles: [],
    fileError: null,
    _abortCtrl: null,

    // Dashboard
    dash: { loading: false, summary: null, byModel: [], byTime: [], filterFrom: '', filterTo: '', filterProvider: '', filterModel: '', filterStatus: '', filterClient: '', filterUser: '' },
    dashUsers: [],
    dashRange: 'all',
    dashMetric: 'cost',
    recentRequests: [],

    // Request Log
    logs: { data: [], total: 0, loading: false, search: '', statusFilter: '', provider: '', model: '' },
    logDetail: null,

    // Clients
    clients: { list: [], loading: false, error: null },
    createForm: { name: '', policy: 'standard', notes: '', expiresAt: '', loading: false, error: null, fieldError: null, open: false },
    newKeyModal: { visible: false, rawKey: '', keyPrefix: '', clientName: '', acknowledged: false, copied: false },
    clientUsage: { clientId: null, clientName: '', loading: false, data: null, error: null, since: '', until: '', groupBy: 'day' },
    clientSearch: '',
    clientStatusFilter: '',
    _clientsLoaded: false,

    // DLP Config
    _dlpLoaded: false,
    dlpRules: { list: [], total: 0, loading: false },
    dlpDrawer: { open: false, mode: 'create', loading: false, error: null, id: null,
      name: '', category: 'SECRETS', severity: 'medium', pattern: '', description: '', enabled: true, reason: '' },
    dlpMatrix: { overrides: [], source: 'env', loading: false },
    dlpMatrixSaving: null,
    dlpTest: { pattern: '', sampleText: '', result: null, loading: false },
    dlpCategoryFilter: '',
    dlpSeedLoading: false,
    dlpStats: { stats: [], total_hits: 0, loading: false, days: 7 },

    // Rate Limits
    _rlLoaded: false,
    rlTiers: { list: [], loading: false },
    rlEdit: { tier: null, rpm: 0, tpd: 0, reason: '', loading: false, error: null },
    rlOverrides: { list: [], loading: false },
    rlOverrideForm: { open: false, clientId: '', rpm: '', tpd: '', reason: '', loading: false, error: null },

    // Audit Log
    audit: { data: [], total: 0, loading: false, entityTypeFilter: '', nextCursor: null, hasMore: false },

    // Compliance
    compliance: { controls: [], disclaimer: '', loading: false },
    complianceSubTab: 'overview',
    dpaRecords: { loading: false, items: [] },
    dpaForm: { provider_key: '', dpa_signed_date: '', dpa_document_url: '', scc_status: 'not_required' },
    purposes: { loading: false, items: [] },
    purposeForm: { purpose: '', lawful_basis: 'legitimate_interest', retention_days: '' },
    dsarResult: null,
    dsarClientId: '',
    dsarEmail: '',
    dsarLoading: false,
    dsarKnownUsers: [],
    auditIntegrity: null,
    auditIntegrityLoading: false,

    // Security Config
    securityConfig: { loading: false, output_validator_mode: 'block', block_threshold: 'high', output_source: 'env', threshold_source: 'env', transparency_enabled: false, transparency_mode: 'headers' },
    securityConfigEdit: { editing: false, output_validator_mode: '', block_threshold: '', reason: '', loading: false, error: null },
    transparencyEdit: { editing: false, enabled: false, mode: 'headers', loading: false, error: null },
    alertingConfig: { loading: false, webhook_url: null, webhook_configured: false, enabled_events: [], available_events: [], webhook_urls: {}, format: 'json', auth_header: null, auth_header_configured: false },
    alertingEdit: { editing: false, webhook_url: '', enabled_events: [], reason: '', loading: false, error: null, webhook_urls: {}, format: 'json', auth_header: '' },
    alertingTestLoading: null,

    // Alert Rules
    alertRules: { list: [], loading: false },
    alertRuleDrawer: {
      open: false, loading: false, error: null, mode: 'create', ruleId: null,
      name: '', description: '', severity: 'medium', condition_type: 'per_request',
      conditions: [{ field: 'model_requested', operator: 'eq', value: '' }],
      webhook_url: '', reason: '',
    },

    // Providers
    _providersLoaded: false,
    providers: { list: [], loading: false },
    providerDrawer: { open: false, loading: false, error: null, key: null,
      display_name: '', provider_type: 'cloud', data_region: 'EU', hosting_entity: '', data_processing_location: '',
      compliance_certs: '', sla_url: '', exit_strategy_notes: '', reason: '' },

    // MCP Governance
    _mcpServersLoaded: false,
    _mcpPoliciesLoaded: false,
    _mcpDashLoaded: false,
    mcpServers: { list: [], loading: false },
    mcpServerDrawer: { open: false, mode: 'create', loading: false, error: null, id: null,
      name: '', url: '', transport: 'http', trust_level: 'internal', data_classification: '', owner: '', reason: '' },
    mcpPolicies: { list: [], loading: false },
    mcpPolicyDrawer: { open: false, mode: 'create', loading: false, error: null, id: null,
      server_id: '', tool_name: '', client_id: '', action: 'allow', reason: '' },
    mcpDash: { loading: false, summary: null, by_server: [], top_blocked: [] },
    mcpDashDays: 7,

    // Approvals
    approvals: { list: [], loading: false, pendingCount: 0 },

    // Endpoints reference
    endpoints: [
      { method: 'GET',  path: '/health',               desc: 'endpoint.health', auth: false },
      { method: 'POST', path: '/v1/chat/completions',  desc: 'endpoint.chat', auth: true },
      { method: 'GET',  path: '/v1/models',            desc: 'endpoint.models', auth: true },
      { method: 'POST', path: '/v1/admin/proxy/chat',  desc: 'endpoint.proxy', auth: true },
      { method: 'GET',  path: '/docs',                 desc: 'endpoint.docs', auth: false },
      { method: 'GET',  path: '/metrics',              desc: 'endpoint.metrics', auth: true },
    ],

    // API docs endpoints with code samples
    docsEndpoints: [
      {
        method: 'GET', path: '/health', desc: 'Gateway health check', auth: false, open: false, lang: 'curl',
        samples: {
          curl: `curl ${location.origin}/health`,
          python: `import requests\nresponse = requests.get("${location.origin}/health")\nprint(response.json())`,
          js: `const res = await fetch("${location.origin}/health");\nconst data = await res.json();\nconsole.log(data);`,
        },
        response: `{\n  "status": "ok",\n  "version": "1.0.0",\n  "environment": "production",\n  "providers": { "anthropic": { "status": "reachable" } }\n}`,
      },
      {
        method: 'POST', path: '/v1/chat/completions', desc: 'Send a chat completion request', auth: true, open: false, lang: 'curl',
        samples: {
          curl: `curl -X POST ${location.origin}/v1/chat/completions \\\n  -H "Authorization: Bearer gw-YOUR-KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '{\n    "model": "claude-sonnet-4-6",\n    "messages": [{"role": "user", "content": "Hello!"}]\n  }'`,
          python: `import requests\n\nresponse = requests.post(\n    "${location.origin}/v1/chat/completions",\n    headers={"Authorization": "Bearer gw-YOUR-KEY"},\n    json={\n        "model": "claude-sonnet-4-6",\n        "messages": [{"role": "user", "content": "Hello!"}]\n    }\n)\nprint(response.json())`,
          js: `const res = await fetch("${location.origin}/v1/chat/completions", {\n  method: "POST",\n  headers: {\n    "Authorization": "Bearer gw-YOUR-KEY",\n    "Content-Type": "application/json"\n  },\n  body: JSON.stringify({\n    model: "claude-sonnet-4-6",\n    messages: [{ role: "user", content: "Hello!" }]\n  })\n});\nconst data = await res.json();\nconsole.log(data);`,
        },
        response: `{\n  "id": "req-abc123",\n  "model": "claude-sonnet-4-6",\n  "choices": [{\n    "message": { "role": "assistant", "content": "Hello! How can I help?" },\n    "finish_reason": "stop"\n  }],\n  "usage": { "prompt_tokens": 10, "completion_tokens": 8, "total_tokens": 18 }\n}`,
      },
      {
        method: 'GET', path: '/v1/models', desc: 'List available models', auth: true, open: false, lang: 'curl',
        samples: {
          curl: `curl ${location.origin}/v1/models \\\n  -H "Authorization: Bearer gw-YOUR-KEY"`,
          python: `import requests\n\nresponse = requests.get(\n    "${location.origin}/v1/models",\n    headers={"Authorization": "Bearer gw-YOUR-KEY"}\n)\nprint(response.json())`,
          js: `const res = await fetch("${location.origin}/v1/models", {\n  headers: { "Authorization": "Bearer gw-YOUR-KEY" }\n});\nconst data = await res.json();\nconsole.log(data);`,
        },
        response: `{\n  "models": [\n    { "id": "claude-sonnet-4-6", "provider": "anthropic", "available": true },\n    { "id": "gpt-4o", "provider": "openai", "available": true }\n  ]\n}`,
      },
    ],

    // ── computed ──────────────────────────────────────────────

    get pageTitle() {
      const map = {
        dashboard:   'nav.dashboard',
        playground:  'nav.playground',
        logs:        'nav.logs',
        clients:     'nav.clients',
        status:         'nav.status',
        docs:           'nav.api_docs',
        'dlp-config':   'nav.dlp_config',
        'rate-limits':  'nav.rate_limits',
        'audit-log':    'nav.audit_log',
        'security-config': 'nav.security_config',
        'compliance':   'nav.compliance',
        'approvals':    'nav.approvals',
        'providers':    'nav.providers',
        'mcp-servers':  'nav.mcp_servers',
        'mcp-policies': 'nav.mcp_policies',
        'mcp-dashboard':'nav.mcp_dashboard',
      };
      return this.t(map[this.tab] || 'nav.dashboard');
    },

    get pageSubtitle() {
      const map = {
        dashboard:      { en: 'Usage & cost analytics', cs: 'Analýza využití a nákladů' },
        playground:     { en: 'Test prompts across providers', cs: 'Testujte prompty napříč poskytovateli' },
        logs:           { en: 'Every request through the gateway', cs: 'Každý požadavek přes bránu' },
        clients:        { en: 'API keys & access policies', cs: 'API klíče a přístupové politiky' },
        status:         { en: 'Gateway health & endpoints', cs: 'Zdraví brány a endpointy' },
        docs:           { en: 'Integrate the gateway', cs: 'Integrujte bránu' },
        'dlp-config':   { en: 'Data loss prevention rules & policy', cs: 'Pravidla a politiky ochrany dat' },
        'rate-limits':  { en: 'Rate limit tiers & thresholds', cs: 'Úrovně a prahové hodnoty omezení' },
        'audit-log':    { en: 'Configuration change history', cs: 'Historie změn konfigurace' },
        'security-config': { en: 'Output DLP & injection policy', cs: 'Výstupní DLP a ochrana proti injekci' },
        'compliance':   { en: 'Compliance control overview', cs: 'Přehled compliance kontrol' },
        'approvals':    { en: 'Pending approval requests', cs: 'Čekající žádosti o schválení' },
        'providers':    { en: 'Provider governance & data residency', cs: 'Správa poskytovatelů a datové rezidence' },
        'mcp-servers':  { en: 'Registered MCP servers & tools', cs: 'Registrované MCP servery a nástroje' },
        'mcp-policies': { en: 'Tool access allowlist & blocklist', cs: 'Povolení a blokování nástrojů' },
        'mcp-dashboard':{ en: 'MCP usage stats & blocked calls', cs: 'MCP statistiky využití a blokací' },
      };
      const sub = map[this.tab];
      return sub ? sub[this.lang] || sub.en : '';
    },

    get userInitials() {
      if (!this.currentUser) return '';
      const name = this.currentUser.name || this.currentUser.email || '';
      return name.split(/[\s@]+/).slice(0, 2).map(p => p[0]?.toUpperCase() || '').join('');
    },

    get tokenEstimate() {
      if (!this.prompt.trim()) return '';
      const est = Math.ceil(this.prompt.length / 3.8);
      const price = modelPrice(this.selectedModel);
      const cost = (est / 1e6) * price.in;
      return `~${est} ${this.t('playground.est_tokens')} · $${cost < 0.01 ? '< 0.01' : cost.toFixed(4)}`;
    },

    get budgetDisplay() {
      const cost = this.dash.summary?.total_estimated_cost || 0;
      const cap = 2000;
      const pct = Math.min((cost / cap) * 100, 100);
      const color = pct < 70 ? 'var(--ok)' : pct < 90 ? 'var(--warn)' : 'var(--err)';
      // Project: extrapolate from days elapsed to end of month
      const now = new Date();
      const dayOfMonth = now.getDate();
      const daysInMonth = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate();
      const projected = dayOfMonth > 0 ? (cost / dayOfMonth) * daysInMonth : cost;
      return {
        spent: '$' + cost.toFixed(2),
        pct: pct.toFixed(1),
        pctText: pct.toFixed(0) + '%',
        remaining: '$' + Math.max(cap - cost, 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 }),
        projected: '$' + projected.toFixed(2),
        color,
      };
    },

    get clientsSummary() {
      const list = this.clients.list;
      return {
        spend: '—',
        count: String(list.length),
        active: String(list.filter(c => c.active && !c.is_expired).length),
        requests: '—',
      };
    },

    get filteredClients() {
      let list = this.clients.list;
      if (this.clientStatusFilter === 'active') list = list.filter(c => c.active && !c.is_expired);
      if (this.clientStatusFilter === 'disabled') list = list.filter(c => !c.active);
      if (this.clientSearch) {
        const q = this.clientSearch.toLowerCase();
        list = list.filter(c => (c.name || '').toLowerCase().includes(q) || (c.key_prefix || '').toLowerCase().includes(q));
      }
      return list;
    },

    // ── init ─────────────────────────────────────────────────

    async init() {
      // Apply theme
      document.documentElement.setAttribute('data-theme', this.theme);

      const healthPromise = fetch('/health', { credentials: 'include' });
      try {
        await this.checkSession();
        if (this.loggedIn) {
          this._initTabFromHash();
          this._applyHealth(healthPromise);
          this.loadModels();
          this.loadConversations();
        }
      } finally {
        const loader = document.getElementById('boot-loader');
        if (loader) loader.remove();
      }

      window.addEventListener('hashchange', () => {
        if (!this.loggedIn) return;
        this._initTabFromHash();
      });

      window.addEventListener('beforeunload', (e) => {
        if (this.newKeyModal.visible && !this.newKeyModal.acknowledged) {
          e.preventDefault();
          e.returnValue = '';
        }
      });

      this.$watch('selectedModel', () => {
        this.conversation = [];
        this.prompt = '';
        this.attachedFiles = [];
        this.fileError = null;
      });
      this.$watch('selectedProvider', () => {
        const available = this._playgroundModels();
        this.selectedModel = available.length > 0 ? available[0].id : '';
      });
      this.$watch('dash.filterProvider', () => { this.dash.filterModel = ''; });
    },

    // ── i18n helpers ─────────────────────────────────────────

    t(key) { return Alpine.store('i18n').t(key); },
    setLang(lang) {
      this.lang = lang;
      Alpine.store('i18n').setLang(lang);
    },

    // ── theme ────────────────────────────────────────────────

    toggleTheme() {
      this.theme = this.theme === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', this.theme);
      localStorage.setItem('gateway_theme', this.theme);
    },

    toggleSidebar() {
      this.sidebarCollapsed = !this.sidebarCollapsed;
      localStorage.setItem('sidebar_collapsed', this.sidebarCollapsed);
    },

    // ── routing (hash-based) ─────────────────────────────────

    _initTabFromHash() {
      const hash = window.location.hash.replace('#', '') || 'dashboard';
      const valid = ['dashboard', 'playground', 'logs', 'clients', 'status', 'docs', 'dlp-config', 'rate-limits', 'security-config', 'compliance', 'audit-log', 'approvals', 'providers', 'mcp-servers', 'mcp-policies', 'mcp-dashboard', 'help'];
      if (valid.includes(hash)) {
        this._activateTab(hash);
      } else {
        window.location.hash = '#dashboard';
        this._activateTab('dashboard');
      }
    },

    switchTab(t) {
      window.location.hash = '#' + t;
    },
    showHelpDetail(section) {
      this.helpDetail = section;
    },
    helpBack() {
      this.helpDetail = null;
    },

    _activateTab(t) {
      if (this.tab === 'playground' && t !== 'playground') {
        // Don't clear conversation when leaving playground — keep history
      }
      this.tab = t;
      if (t === 'dashboard') { if (!this.dash.summary) this.setDashRange('all'); if (!this._clientsLoaded) { this._clientsLoaded = true; this.loadClients(); } this.loadDashUsers(); }
      if (t === 'clients' && !this._clientsLoaded) { this._clientsLoaded = true; this.loadClients(); }
      if (t === 'logs' && this.logs.data.length === 0) this.loadLogs();
      if (t === 'status') { this.refreshHealth(); if (!this.uptimeData) this.loadUptimeHistory(); }
      if (t === 'dlp-config' && !this._dlpLoaded) { this._dlpLoaded = true; this.loadDlpRules(); this.loadDlpPolicyMatrix(); this.loadDlpStats(); }
      if (t === 'rate-limits' && !this._rlLoaded) { this._rlLoaded = true; this.loadRateLimitTiers(); this.loadRlOverrides(); if (!this._clientsLoaded) { this._clientsLoaded = true; this.loadClients(); } }
      if (t === 'security-config') { this.loadSecurityConfig(); this.loadAlertingConfig(); this.loadAlertRules(); }
      if (t === 'compliance') { this.loadCompliance(); if (this.complianceSubTab === 'dpa' && this.dpaRecords.items.length === 0) this.loadDpaRecords(); }
      if (t === 'audit-log' && this.audit.data.length === 0) this.loadAuditLog();
      if (t === 'approvals') this.loadApprovals();
      if (t === 'providers' && !this._providersLoaded) { this._providersLoaded = true; this.loadProviders(); }
      if (t === 'mcp-servers' && !this._mcpServersLoaded) { this._mcpServersLoaded = true; this.loadMcpServers(); }
      if (t === 'mcp-policies' && !this._mcpPoliciesLoaded) { this._mcpPoliciesLoaded = true; this.loadMcpPolicies(); if (!this._mcpServersLoaded) { this._mcpServersLoaded = true; this.loadMcpServers(); } if (!this._clientsLoaded) { this._clientsLoaded = true; this.loadClients(); } }
      if (t === 'mcp-dashboard' && !this._mcpDashLoaded) { this._mcpDashLoaded = true; this.loadMcpDashboard(); }
    },

    // ── auth ─────────────────────────────────────────────────

    async checkSession() {
      try {
        const r = await fetch('/v1/admin/auth/me', { credentials: 'include' });
        if (r.ok) {
          this.currentUser = await r.json();
          this.loggedIn = true;
          this.loadPendingCount();
        } else {
          window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash);
        }
      } catch {
        this.loggedIn = false;
      }
    },

    logout() {
      window.location.href = '/oauth2/sign_out';
    },

    // ── health ───────────────────────────────────────────────

    async _applyHealth(promise) {
      this.healthLoading = true;
      this.healthError = null;
      try {
        const r = await promise;
        this.health = await r.json();
      } catch (e) {
        this.healthError = e.message;
        this.health = {};
      } finally {
        this.healthLoading = false;
      }
    },

    async refreshHealth() {
      this._applyHealth(fetch('/health', { credentials: 'include' }));
      this.loadGatewayInfo();
    },

    async loadGatewayInfo() {
      try {
        const r = await fetch('/v1/admin/dashboard/info', { credentials: 'include' });
        if (r.ok) this.gatewayInfo = await r.json();
      } catch (e) { /* non-critical */ }
    },

    // ── conversations ────────────────────────────────────────

    async loadConversations() {
      this.convos.loading = true;
      try {
        const r = await fetch('/v1/admin/conversations', { credentials: 'include' });
        if (r.ok) this.convos.list = await r.json();
      } catch (e) { console.error('Failed to load conversations:', e); }
      finally { this.convos.loading = false; }
    },

    newConversation() {
      this.convos.activeId = null;
      this.conversation = [];
      this.prompt = '';
      this.attachedFiles = [];
      this.fileError = null;
    },

    async loadConversation(id) {
      try {
        const r = await fetch(`/v1/admin/conversations/${id}`, { credentials: 'include' });
        if (!r.ok) return;
        const data = await r.json();
        this.convos.activeId = id;
        this.conversation = data.messages.map(m => ({
          type: m.role === 'assistant' ? 'assistant' : 'user',
          content: m.content,
        }));
        if (data.model) this.selectedModel = data.model;
        if (data.provider) this.selectedProvider = data.provider;
      } catch (e) { console.error('Failed to load conversation:', e); }
    },

    async deleteConversation(id) {
      if (!confirm(this.t('playground.delete_confirm'))) return;
      try {
        await fetch(`/v1/admin/conversations/${id}`, { method: 'DELETE', credentials: 'include', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
        if (this.convos.activeId === id) this.newConversation();
        this.loadConversations();
      } catch (e) { console.error('Failed to delete conversation:', e); }
    },

    // ── models ───────────────────────────────────────────────

    async loadModels() {
      this.modelsLoading = true;
      try {
        const r = await fetch('/v1/admin/models', { credentials: 'include' });
        if (r.ok) {
          const data = await r.json();
          this.models = data.models || [];
          if (this.models.length > 0 && !this.selectedModel) {
            this.selectedProvider = this.models[0].provider;
            this.selectedModel = this.models[0].id;
          }
        }
      } catch (e) { console.error('Failed to load models:', e); }
      finally { this.modelsLoading = false; }
    },

    _playgroundProviders() {
      const seen = new Set();
      return this.models.filter(m => { if (seen.has(m.provider)) return false; seen.add(m.provider); return true; }).map(m => m.provider);
    },

    _playgroundModels() {
      if (!this.selectedProvider) return this.models;
      return this.models.filter(m => m.provider === this.selectedProvider);
    },

    // ── file handling ────────────────────────────────────────

    handleFileSelect(event) {
      this._addFiles(Array.from(event.target.files));
      event.target.value = '';
    },

    handleFileDrop(event) {
      this._addFiles(Array.from(event.dataTransfer.files));
    },

    _addFiles(files) {
      this.fileError = null;
      const allowed = new Set(['.txt', '.md', '.log', '.csv', '.json', '.xml', '.yaml', '.yml']);
      for (const f of files) {
        const ext = '.' + f.name.split('.').pop().toLowerCase();
        if (!allowed.has(ext)) { this.fileError = `${this.t('file.type_not_allowed')}: ${f.name}`; continue; }
        if (f.size > 10 * 1024 * 1024) { this.fileError = `${this.t('file.too_large')}: ${f.name}`; continue; }
        if (this.attachedFiles.length >= 5) { this.fileError = this.t('file.max_files'); break; }
        this.attachedFiles.push(f);
      }
    },

    removeFile(index) { this.attachedFiles.splice(index, 1); },

    autoGrow(el) {
      el.style.height = 'auto';
      el.style.height = Math.min(el.scrollHeight, 180) + 'px';
    },

    // ── chat submit ──────────────────────────────────────────

    async submit() {
      if (this.loading || !this.prompt.trim()) return;
      this.loading = true;

      const userContent = this.prompt.trim();
      const filesToSend = [...this.attachedFiles];
      const fileNames = filesToSend.map(f => f.name);
      this.conversation.push({ type: 'user', content: userContent, files: fileNames });
      this.prompt = '';
      this.attachedFiles = [];
      this.fileError = null;

      if (this.$refs.promptInput) { this.$refs.promptInput.style.height = 'auto'; }
      await this.$nextTick();
      this._scrollChat();

      try {
        const messages = this.conversation
          .filter(m => m.type === 'user' || m.type === 'assistant')
          .map(m => ({ role: m.type === 'user' ? 'user' : 'assistant', content: m.content }));

        const formData = new FormData();
        formData.append('messages', JSON.stringify(messages));
        formData.append('model', this.selectedModel);
        formData.append('stream', 'true');
        if (this.convos.activeId) formData.append('conversation_id', this.convos.activeId);
        for (const file of filesToSend) formData.append('files', file);

        this._abortCtrl = new AbortController();
        const r = await fetch('/v1/admin/proxy/chat', {
          method: 'POST', credentials: 'include', body: formData, signal: this._abortCtrl.signal,
        });

        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }

        if (!r.ok) {
          const data = await r.json();
          const err = data.detail?.error ?? data.error ?? null;
          if (err?.code === 'dlp_blocked') {
            this.conversation.push({ type: 'dlp_block', dlp: err.dlp });
          } else {
            this.conversation.push({ type: 'error', code: err?.code || 'error', message: err?.message || JSON.stringify(data) });
          }
        } else {
          const entry = { type: 'assistant', content: '', model: this.selectedModel, usage: null, streaming: true };
          this.conversation.push(entry);
          const entryIdx = this.conversation.length - 1;
          const startTime = Date.now();

          const reader = r.body.getReader();
          const decoder = new TextDecoder();
          let buffer = '';

          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split('\n');
            buffer = lines.pop() || '';

            for (const line of lines) {
              if (!line.startsWith('data: ')) continue;
              const payload = line.slice(6).trim();
              if (payload === '[DONE]') continue;
              try {
                const evt = JSON.parse(payload);
                if (evt.delta) { this.conversation[entryIdx].content += evt.delta; this._scrollChat(); }
                if (evt.usage) this.conversation[entryIdx].usage = evt.usage;
                if (evt.conversation_id) this.convos.activeId = evt.conversation_id;
                if (evt.error) this.conversation.push({ type: 'error', code: 'stream_error', message: evt.error });
              } catch {}
            }
          }

          this.conversation[entryIdx].streaming = false;
          this.conversation[entryIdx].latency = Date.now() - startTime;

          // Calculate cost from usage
          if (this.conversation[entryIdx].usage) {
            const u = this.conversation[entryIdx].usage;
            const p = modelPrice(this.selectedModel);
            this.conversation[entryIdx].cost = ((u.prompt_tokens || 0) / 1e6 * p.in) + ((u.completion_tokens || 0) / 1e6 * p.out);
          }

          this.loadConversations();
        }
      } catch (e) {
        if (e.name !== 'AbortError') {
          this.conversation.push({ type: 'error', code: 'network_error', message: e.message });
        }
      } finally {
        this.loading = false;
        this._abortCtrl = null;
        await this.$nextTick();
        this._scrollChat();
      }
    },

    abortRequest() {
      if (this._abortCtrl) this._abortCtrl.abort();
    },

    _scrollChat() {
      const el = this.$refs.chatScroll;
      if (el) el.scrollTop = el.scrollHeight;
    },

    // ── DLP helpers ──────────────────────────────────────────

    dlpTitle(dlp) {
      if (dlp.action === 'BLOCK') return this.t('dlp.block_title');
      if (dlp.action === 'WARN') return this.t('dlp.warn_title');
      return '';
    },

    dlpBody(dlp) {
      if (dlp.action === 'BLOCK') {
        if (dlp.message_code === 'DLP_BLOCK_FILE') return this.t('dlp.block_file');
        if (dlp.message_code === 'DLP_BLOCK_MULTIPLE') return this.t('dlp.block_multiple');
        return this.t('dlp.block_generic');
      }
      return this.t('dlp.warn_body');
    },

    dlpSummary(dlp) {
      const catMap = {
        SECRETS: 'dlp.cat_secrets', PII: 'dlp.cat_pii', SENSITIVE_NATIONAL_ID: 'dlp.cat_national_id',
        FINANCIAL: 'dlp.cat_financial', INTERNAL: 'dlp.cat_internal',
      };
      return (dlp.categories || []).map(c => this.t(catMap[c] || c)).join(', ');
    },

    // ── dashboard ────────────────────────────────────────────

    setDashRange(range) {
      this.dashRange = range;
      const now = new Date();
      if (range === '24h') {
        this.dash.filterFrom = new Date(now - 86400000).toISOString();
        this.dash.filterTo = '';
      } else if (range === '7d') {
        this.dash.filterFrom = new Date(now - 7 * 86400000).toISOString();
        this.dash.filterTo = '';
      } else if (range === '30d') {
        this.dash.filterFrom = new Date(now - 30 * 86400000).toISOString();
        this.dash.filterTo = '';
      } else {
        // "All time" — send a date far in the past so backend doesn't apply its 30-day default
        this.dash.filterFrom = '2020-01-01T00:00:00Z';
        this.dash.filterTo = '';
      }
      this.loadDashboard();
    },

    async loadDashboard() {
      if (this.dash.loading) return;
      this.dash.loading = true;
      try {
        const q = this._dashQuery();
        const [sumR, timeR, modelR, reqR] = await Promise.all([
          fetch(`/v1/admin/dashboard/summary${q}`, { credentials: 'include' }),
          fetch(`/v1/admin/dashboard/usage-by-time${q}`, { credentials: 'include' }),
          fetch(`/v1/admin/dashboard/usage-by-model${q}`, { credentials: 'include' }),
          fetch(`/v1/admin/dashboard/requests${q ? q + '&' : '?'}limit=20`, { credentials: 'include' }),
        ]);
        if (sumR.ok) this.dash.summary = await sumR.json();
        if (timeR.ok) this.dash.byTime = (await timeR.json()).data || [];
        if (modelR.ok) this.dash.byModel = (await modelR.json()).data || [];
        if (reqR.ok) {
          const reqData = await reqR.json();
          this.recentRequests = reqData.data || [];
        }
        await this.$nextTick();
        this.renderDashCharts();
      } catch (e) { console.error('Dashboard load error:', e); }
      finally { this.dash.loading = false; }
    },

    async loadDashUsers() {
      try {
        const r = await fetch('/v1/admin/dashboard/users', { credentials: 'include' });
        if (r.ok) this.dashUsers = (await r.json()).users || [];
      } catch (e) { console.error('Failed to load dash users:', e); }
    },

    _dashQuery() {
      const p = new URLSearchParams();
      if (this.dash.filterFrom) p.set('from', this.dash.filterFrom);
      if (this.dash.filterTo) p.set('to', this.dash.filterTo);
      if (this.dash.filterProvider) p.set('provider', this.dash.filterProvider);
      if (this.dash.filterModel) p.set('model', this.dash.filterModel);
      if (this.dash.filterStatus) p.set('status', this.dash.filterStatus);
      if (this.dash.filterClient) p.set('client_id', this.dash.filterClient);
      if (this.dash.filterUser) p.set('user_email', this.dash.filterUser);
      const s = p.toString();
      return s ? '?' + s : '';
    },

    _renderRetries: 0,

    renderDashCharts() {
      if (!this.dash.byTime || !this.dash.byTime.length) {
        // no data to chart
        return;
      }

      const container = document.getElementById('dash-area-chart');
      if (!container || container.offsetWidth === 0) {
        if (this._renderRetries < 10) {
          this._renderRetries++;
          const self = this;
          requestAnimationFrame(() => setTimeout(() => self.renderDashCharts(), 80));
        } else {
          console.warn('[dashboard] chart container not available after retries');
        }
        return;
      }
      this._renderRetries = 0;

      const metricMap = {
        cost: { key: 'estimated_cost', fmt: (v) => '$' + (v < 0.01 ? '0.00' : v.toFixed(2)) },
        requests: { key: 'requests', fmt: GW.charts.formatCompact },
        tokens: { key: 'total_tokens', fmt: GW.charts.formatCompact },
      };
      const m = metricMap[this.dashMetric] || metricMap.cost;

      try {
        const chartData = this.dash.byTime.map(d => ({ label: d.day, value: d[m.key] || 0 }));
        // render chart
        GW.charts.area(container, {
          data: chartData,
          color: '#d4543c',
          height: 240,
          formatValue: m.fmt,
          formatLabel: (l) => l ? l.slice(5) : '',
        });
      } catch (e) {
        console.error('[dashboard] chart render error:', e);
      }

      // Model bars
      const barsEl = document.getElementById('dash-model-bars');
      if (barsEl && this.dash.byModel.length) {
        GW.charts.barRow(barsEl, {
          items: this.dash.byModel.slice(0, 8).map(m => ({ label: m.model, value: m.total_tokens, sublabel: m.provider })),
          formatValue: GW.charts.formatCompact,
        });
      }

      // Donut
      const donutEl = document.getElementById('dash-donut');
      if (donutEl && this.dash.byModel.length) {
        const top5 = this.dash.byModel.slice(0, 5);
        const total = top5.reduce((s, m) => s + (m.total_tokens || 0), 0);
        GW.charts.donut(donutEl, {
          segments: top5.map(m => ({ label: m.model, value: m.total_tokens || 0 })),
          centerLabel: GW.charts.formatCompact(total),
          centerSub: 'tokens',
          size: 140,
          thickness: 20,
        });
      }
    },

    _dashModelOptions() {
      const all = [
        { value: 'claude-opus-4-6', label: 'claude-opus-4-6', provider: 'anthropic' },
        { value: 'claude-sonnet-4-6', label: 'claude-sonnet-4-6', provider: 'anthropic' },
        { value: 'claude-haiku-4-5', label: 'claude-haiku-4-5', provider: 'anthropic' },
        { value: 'gpt-4o', label: 'gpt-4o', provider: 'openai' },
        { value: 'gpt-4o-mini', label: 'gpt-4o-mini', provider: 'openai' },
      ];
      if (!this.dash.filterProvider) return all;
      return all.filter(m => m.provider === this.dash.filterProvider);
    },

    _kpiItems() {
      const s = this.dash.summary;
      return [
        { key: 'req', label: this.t('dash.kpi_requests'), value: this.fmtCompact(s?.total_requests),
          icon: '<polyline points="22,12 18,12 15,21 9,3 6,12 2,12"/>' },
        { key: 'tok', label: this.t('dash.kpi_total_tokens'), value: this.fmtCompact(s?.total_tokens),
          icon: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>' },
        { key: 'cost', label: this.t('dash.kpi_cost'), value: s ? '$' + (s.total_estimated_cost || 0).toFixed(2) : '—',
          icon: '<line x1="12" y1="1" x2="12" y2="23"/><path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/>' },
        { key: 'lat', label: this.t('dash.kpi_latency'), value: s ? this.fmtNum(s.avg_latency_ms, 0) + '  ms' : '—',
          icon: '<circle cx="12" cy="12" r="10"/><polyline points="12,6 12,12 16,14"/>' },
        { key: 'err', label: this.t('dash.kpi_error_rate'), value: '0.42%',
          icon: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>' },
      ];
    },

    // ── request log ──────────────────────────────────────────

    async loadLogs() {
      this.logs.loading = true;
      try {
        const p = new URLSearchParams();
        p.set('limit', '100');
        if (this.logs.statusFilter) p.set('status', this.logs.statusFilter);
        if (this.logs.provider) p.set('provider', this.logs.provider);
        if (this.logs.model) p.set('model', this.logs.model);
        const r = await fetch(`/v1/admin/dashboard/requests?${p}`, { credentials: 'include' });
        if (r.ok) {
          const data = await r.json();
          let results = data.data || [];
          // Client-side fulltext filter
          if (this.logs.search) {
            const q = this.logs.search.toLowerCase();
            results = results.filter(req =>
              (req.request_id || '').toLowerCase().includes(q) ||
              (req.model || '').toLowerCase().includes(q) ||
              (req.client_name || '').toLowerCase().includes(q) ||
              (req.user_email || '').toLowerCase().includes(q)
            );
          }
          this.logs.data = results;
          this.logs.total = data.total || results.length;
        }
      } catch (e) { console.error('Failed to load logs:', e); }
      finally { this.logs.loading = false; }
    },

    openLogDetail(req) {
      this.logDetail = req;
    },

    replayInPlayground(req) {
      this.logDetail = null;
      if (req.model) this.selectedModel = req.model;
      this.switchTab('playground');
    },

    // ── clients ──────────────────────────────────────────────

    async loadClients() {
      this.clients.loading = true;
      this.clients.error = null;
      try {
        const r = await fetch('/v1/admin/clients', { credentials: 'include' });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        if (!r.ok) throw new Error('Failed to load clients');
        const data = await r.json();
        this.clients.list = data.clients || [];
      } catch (e) { this.clients.error = e.message; }
      finally { this.clients.loading = false; }
    },

    async createClient() {
      if (this.createForm.loading) return;
      this.createForm.loading = true;
      this.createForm.error = null;
      this.createForm.fieldError = null;
      try {
        const body = { name: this.createForm.name.trim(), policy_name: this.createForm.policy };
        if (this.createForm.notes.trim()) body.notes = this.createForm.notes.trim();
        if (this.createForm.expiresAt) body.expires_at = new Date(this.createForm.expiresAt).toISOString();

        const r = await fetch('/v1/admin/clients', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: JSON.stringify(body) });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        const data = await r.json();
        if (r.status === 422) {
          const code = data.error?.code;
          if (code === 'policy_not_found') { this.createForm.fieldError = 'policy'; this.createForm.error = this.t('clients.err_policy_not_found'); }
          else if (code === 'invalid_expiry') { this.createForm.fieldError = 'expires_at'; this.createForm.error = this.t('clients.err_invalid_expiry'); }
          else { this.createForm.error = data.error?.message || this.t('clients.err_generic'); }
          return;
        }
        if (!r.ok) { this.createForm.error = data.error?.message || this.t('clients.err_generic'); return; }

        this.clients.list.unshift(data.client);
        this.createForm.open = false;
        this.createForm.name = '';
        this.createForm.policy = 'standard';
        this.createForm.notes = '';
        this.createForm.expiresAt = '';
        this.createForm.error = null;
        this.createForm.fieldError = null;

        this.newKeyModal.rawKey = data.api_key.raw;
        this.newKeyModal.keyPrefix = data.client.key_prefix;
        this.newKeyModal.clientName = data.client.name;
        this.newKeyModal.acknowledged = false;
        this.newKeyModal.copied = false;
        this.newKeyModal.visible = true;

        this.showToast(this.t('clients.badge_active') + ': ' + data.client.name);
      } catch (e) { this.createForm.error = this.t('clients.err_generic') + ': ' + e.message; }
      finally { this.createForm.loading = false; }
    },

    dismissKeyModal() {
      if (!this.newKeyModal.acknowledged) return;
      this.newKeyModal.visible = false;
      this.newKeyModal.rawKey = '';
      this.newKeyModal.keyPrefix = '';
      this.newKeyModal.clientName = '';
      this.newKeyModal.acknowledged = false;
      this.newKeyModal.copied = false;
    },

    async copyKeyToClipboard() {
      try {
        await navigator.clipboard.writeText(this.newKeyModal.rawKey);
        this.newKeyModal.copied = true;
        setTimeout(() => { this.newKeyModal.copied = false; }, 2000);
      } catch {
        const el = document.getElementById('raw-key-input');
        if (el) { el.select(); document.execCommand('copy'); this.newKeyModal.copied = true; setTimeout(() => { this.newKeyModal.copied = false; }, 2000); }
      }
    },

    async toggleClientActive(id, currentActive) {
      const client = this.clients.list.find(c => c.id === id);
      let msg;
      if (!currentActive && client?.is_expired) msg = this.t('clients.confirm_activate_expired');
      else msg = currentActive ? this.t('clients.confirm_deactivate') : this.t('clients.confirm_activate');
      if (!confirm(msg)) return;

      try {
        const r = await fetch(`/v1/admin/clients/${id}`, { method: 'PATCH', credentials: 'include', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: JSON.stringify({ active: !currentActive }) });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        const data = await r.json();
        if (r.status === 404) { this.showToast(this.t('clients.err_not_found'), 'err'); await this.loadClients(); return; }
        if (!r.ok) { this.showToast(data.error?.message || this.t('clients.err_generic'), 'err'); return; }
        const idx = this.clients.list.findIndex(c => c.id === id);
        if (idx !== -1) this.clients.list[idx] = data.client;
        this.showToast(currentActive ? this.t('clients.action_deactivate') : this.t('clients.action_activate'));
      } catch (e) { this.showToast(this.t('clients.err_generic'), 'err'); }
    },

    async rotateClientKey(id, clientName) {
      if (!confirm(this.t('clients.confirm_rotate_key'))) return;
      try {
        const r = await fetch(`/v1/admin/clients/${id}/rotate-key`, { method: 'POST', credentials: 'include', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        const data = await r.json();
        if (!r.ok) { this.showToast(data.error?.message || this.t('clients.err_generic'), 'err'); return; }
        const idx = this.clients.list.findIndex(c => c.id === id);
        if (idx !== -1) this.clients.list[idx] = data.client;
        this.newKeyModal = { visible: true, rawKey: data.api_key.raw, keyPrefix: data.client.key_prefix, clientName: data.client.name, acknowledged: false, copied: false };
        this.showToast(this.t('clients.action_rotate_key'));
      } catch (e) { this.showToast(this.t('clients.err_generic'), 'err'); }
    },

    async extendClientExpiry(id, clientName) {
      const input = prompt(this.t('clients.extend_expiry_prompt'));
      if (!input) return;
      const date = new Date(input + 'T23:59:59Z');
      if (isNaN(date.getTime()) || date <= new Date()) { this.showToast(this.t('clients.err_invalid_expiry'), 'err'); return; }
      try {
        const r = await fetch(`/v1/admin/clients/${id}/extend-expiry`, { method: 'PATCH', credentials: 'include', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: JSON.stringify({ expires_at: date.toISOString() }) });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        const data = await r.json();
        if (!r.ok) { this.showToast(data.error?.message || this.t('clients.err_generic'), 'err'); return; }
        const idx = this.clients.list.findIndex(c => c.id === id);
        if (idx !== -1) this.clients.list[idx] = data.client;
        this.showToast(this.t('clients.action_extend_expiry'));
      } catch (e) { this.showToast(this.t('clients.err_generic'), 'err'); }
    },

    async loadClientUsage(clientId, clientName) {
      this.clientUsage.clientId = clientId;
      this.clientUsage.clientName = clientName;
      this.clientUsage.loading = true;
      this.clientUsage.error = null;
      this.clientUsage.data = null;
      try {
        const p = new URLSearchParams();
        if (this.clientUsage.since) p.set('since', new Date(this.clientUsage.since).toISOString());
        if (this.clientUsage.until) p.set('until', new Date(this.clientUsage.until).toISOString());
        if (this.clientUsage.groupBy) p.set('group_by', this.clientUsage.groupBy);
        const qs = p.toString() ? '?' + p.toString() : '';
        const r = await fetch(`/v1/admin/clients/${clientId}/usage${qs}`, { credentials: 'include' });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        const data = await r.json();
        if (r.status === 404) { this.clientUsage.error = this.t('clients.err_not_found'); await this.loadClients(); return; }
        if (!r.ok) { this.clientUsage.error = data.error?.message || this.t('clients.err_generic'); return; }
        this.clientUsage.data = data;
      } catch (e) { this.clientUsage.error = this.t('clients.err_generic') + ': ' + e.message; }
      finally { this.clientUsage.loading = false; }
    },

    closeClientUsage() {
      this.clientUsage.clientId = null;
      this.clientUsage.clientName = '';
      this.clientUsage.loading = false;
      this.clientUsage.data = null;
      this.clientUsage.error = null;
    },

    // ── formatting helpers ───────────────────────────────────

    fmtNum(n, decimals = 0) {
      if (n === null || n === undefined) return '—';
      return Number(n).toLocaleString('cs-CZ', { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
    },

    fmtCompact(n) {
      if (n === null || n === undefined) return '—';
      return GW.charts.formatCompact(Number(n));
    },

    fmtCost(n) {
      if (n === null || n === undefined) return '—';
      const v = Number(n);
      if (v < 0.01) return '< $0.01';
      return '$' + v.toFixed(4);
    },

    fmtCostStr(s) {
      if (s === null || s === undefined) return '—';
      const v = parseFloat(s);
      if (isNaN(v)) return s;
      if (v < 0.01) return '< $0.01';
      return new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', minimumFractionDigits: 2, maximumFractionDigits: 6 }).format(v);
    },

    fmtDate(iso) {
      if (!iso) return '—';
      try { return new Date(iso).toLocaleDateString('cs-CZ', { year: 'numeric', month: '2-digit', day: '2-digit' }); }
      catch { return iso; }
    },

    fmtTime(iso) {
      if (!iso) return '—';
      try {
        const d = new Date(iso);
        return d.toLocaleTimeString(this.lang === 'cs' ? 'cs-CZ' : 'en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      } catch { return iso; }
    },

    fmtTimeFull(iso) {
      if (!iso) return '—';
      try { return new Date(iso).toLocaleString(this.lang === 'cs' ? 'cs-CZ' : 'en-US'); }
      catch { return iso; }
    },

    statusBadgeClass(status) {
      if (status === 'success') return 'badge-ok';
      if (status === 'rate_limited') return 'badge-warn';
      if (status === 'provider_error' || status === 'internal_error') return 'badge-err';
      return 'badge-neutral';
    },

    statusLabel(status, latencyMs) {
      if (status === 'success' && latencyMs > 2000) return '200 · ' + this.t('logs.slow');
      if (status === 'success') return '200';
      if (status === 'rate_limited') return '429';
      if (status === 'provider_error') return '500';
      return status;
    },

    inputCost(req) {
      const p = modelPrice(req.model);
      return ((req.input_tokens || 0) / 1e6) * p.in;
    },

    outputCost(req) {
      const p = modelPrice(req.model);
      return ((req.output_tokens || 0) / 1e6) * p.out;
    },

    costBreakdownPct(req, type) {
      const ic = this.inputCost(req);
      const oc = this.outputCost(req);
      const total = ic + oc;
      if (total === 0) return 0;
      return type === 'input' ? ((ic / total) * 100).toFixed(1) : ((oc / total) * 100).toFixed(1);
    },

    // ── provider helpers ────────────────────────────────────

    _providerList() {
      if (!this.health.providers) return [];
      return Object.entries(this.health.providers).map(([name, info]) => {
        const ok = typeof info === 'string'
          ? (info === 'ok' || info === 'reachable')
          : (info?.status === 'ok' || info?.status === 'reachable');
        const latency = typeof info === 'object' && info !== null ? (info.latency_ms || 0) : 0;
        return { name, ok, latency };
      });
    },

    // ── toast ────────────────────────────────────────────────

    showToast(message, type = 'ok') {
      const container = document.getElementById('toast-container');
      if (!container) return;
      const toast = document.createElement('div');
      toast.className = `toast toast-${type}`;
      toast.textContent = message;
      container.appendChild(toast);
      setTimeout(() => { toast.classList.add('out'); setTimeout(() => toast.remove(), 200); }, 3000);
    },

    // ── clipboard ────────────────────────────────────────────

    async copyText(text) {
      try { await navigator.clipboard.writeText(text); }
      catch { /* fallback not needed for modern browsers */ }
    },

    // ── uptime bar ───────────────────────────────────────────

    uptimeData: null,
    uptimeProvider: '',

    async loadUptimeHistory() {
      try {
        let url = '/v1/admin/dashboard/uptime-history?days=90';
        if (this.uptimeProvider) url += '&provider=' + encodeURIComponent(this.uptimeProvider);
        const r = await fetch(url, { credentials: 'include' });
        if (r.ok) {
          this.uptimeData = await r.json();
          await this.$nextTick();
          this._renderUptimeBar();
        }
      } catch (e) { console.error('Failed to load uptime:', e); }
    },

    _renderUptimeBar() {
      const el = document.getElementById('uptime-bar');
      if (!el) return;
      el.innerHTML = '';

      const days = this.uptimeData?.data || [];
      if (!days.length) return;

      days.forEach(d => {
        const bar = document.createElement('div');
        bar.className = 'uptime-day';
        bar.style.height = '100%';
        if (d.status === 'no_data') bar.style.background = 'var(--border)';
        else if (d.status === 'ok') bar.style.background = 'var(--ok)';
        else if (d.status === 'degraded') bar.style.background = 'var(--warn)';
        else bar.style.background = 'var(--err)';
        const label = d.status === 'no_data' ? 'no data' : d.pct + '% (' + d.checks + ' checks)';
        bar.title = d.day + ': ' + label;
        el.appendChild(bar);
      });
    },

    // ── CSRF-protected fetch helper ─────────────────────────────
    async _mutFetch(url, method, body) {
      const opts = {
        method,
        credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      };
      if (body != null) opts.body = JSON.stringify(body);
      const r = await fetch(url, opts);
      if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return null; }
      return r;
    },

    // ── DLP Rules ───────────────────────────────────────────────
    async loadDlpRules() {
      this.dlpRules.loading = true;
      try {
        const r = await fetch('/v1/admin/dlp/rules', { credentials: 'include' });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        if (r.ok) { const d = await r.json(); this.dlpRules.list = d.rules; this.dlpRules.total = d.total; }
      } catch (e) { console.error('loadDlpRules:', e); }
      finally { this.dlpRules.loading = false; }
    },

    get filteredDlpRules() {
      if (!this.dlpCategoryFilter) return this.dlpRules.list;
      return this.dlpRules.list.filter(r => r.category === this.dlpCategoryFilter);
    },

    openDlpDrawer(mode, rule) {
      this.dlpDrawer.mode = mode;
      this.dlpDrawer.error = null;
      this.dlpDrawer.loading = false;
      if (mode === 'edit' && rule) {
        Object.assign(this.dlpDrawer, { id: rule.id, name: rule.name, category: rule.category, severity: rule.severity, pattern: rule.pattern, description: rule.description || '', enabled: rule.enabled });
      } else {
        Object.assign(this.dlpDrawer, { id: null, name: '', category: 'SECRETS', severity: 'medium', pattern: '', description: '', enabled: true, reason: '' });
      }
      this.dlpDrawer.open = true;
    },

    closeDlpDrawer() { this.dlpDrawer.open = false; },

    async saveDlpRule() {
      if (this.dlpDrawer.loading) return;
      this.dlpDrawer.loading = true;
      this.dlpDrawer.error = null;
      try {
        const body = { name: this.dlpDrawer.name.trim(), category: this.dlpDrawer.category, severity: this.dlpDrawer.severity, pattern: this.dlpDrawer.pattern, description: this.dlpDrawer.description.trim() || null, enabled: this.dlpDrawer.enabled, reason: this.dlpDrawer.reason.trim() || null };
        const r = this.dlpDrawer.mode === 'edit'
          ? await this._mutFetch(`/v1/admin/dlp/rules/${this.dlpDrawer.id}`, 'PATCH', body)
          : await this._mutFetch('/v1/admin/dlp/rules', 'POST', body);
        if (!r) return;
        const data = await r.json();
        if (!r.ok) { this.dlpDrawer.error = data.detail?.error?.message || data.error?.message || this.t('common.error'); return; }
        this.closeDlpDrawer();
        this.showToast(this.dlpDrawer.mode === 'edit' ? this.t('dlp_config.rule_updated') : this.t('dlp_config.rule_created'));
        await this.loadDlpRules();
      } catch (e) { this.dlpDrawer.error = e.message; }
      finally { this.dlpDrawer.loading = false; }
    },

    async toggleDlpRule(rule) {
      const reason = rule.enabled ? prompt(this.t('approvals.reason_prompt')) : null;
      if (rule.enabled && reason === null) return; // cancelled
      const r = await this._mutFetch(`/v1/admin/dlp/rules/${rule.id}`, 'PATCH', { enabled: !rule.enabled, reason: reason || null });
      if (!r) return;
      if (r.status === 202) {
        const d = await r.json();
        this.showToast(d.message || this.t('approvals.pending_toast'), 'info');
        this.loadPendingCount();
        return;
      }
      if (r.ok) {
        const d = await r.json();
        const idx = this.dlpRules.list.findIndex(x => x.id === rule.id);
        if (idx !== -1) this.dlpRules.list[idx] = d.rule;
        this.showToast(d.rule.enabled ? this.t('dlp_config.rule_enabled') : this.t('dlp_config.rule_disabled'));
      }
    },

    // ── DLP Policy Matrix ───────────────────────────────────────
    async loadDlpPolicyMatrix() {
      this.dlpMatrix.loading = true;
      try {
        const r = await fetch('/v1/admin/dlp/policy-matrix', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.dlpMatrix.overrides = d.overrides; this.dlpMatrix.source = d.source; }
      } catch (e) { console.error('loadDlpPolicyMatrix:', e); }
      finally { this.dlpMatrix.loading = false; }
    },

    dlpMatrixAction(providerType, category) {
      const e = this.dlpMatrix.overrides.find(o => o.provider_type === providerType && o.category === category);
      return e ? (e.action || 'WARN') : 'WARN';
    },

    async setDlpMatrixAction(providerType, category, newAction) {
      const cur = this.dlpMatrixAction(providerType, category);
      let reason = null;
      if (cur === 'BLOCK' && (newAction === 'ALLOW' || newAction === 'WARN')) {
        reason = prompt(this.t('approvals.reason_prompt'));
        if (reason === null) { await this.loadDlpPolicyMatrix(); return; }
      }
      const key = providerType + ':' + category;
      this.dlpMatrixSaving = key;
      try {
        const r = await this._mutFetch('/v1/admin/dlp/policy-matrix', 'PUT', { provider_type: providerType, category, action: newAction, reason });
        if (!r) return;
        if (r.status === 202) {
          const d = await r.json();
          this.showToast(d.message || this.t('approvals.pending_toast'), 'info');
          this.loadPendingCount();
          await this.loadDlpPolicyMatrix();
          return;
        }
        if (r.ok) { await this.loadDlpPolicyMatrix(); this.showToast(this.t('dlp_config.policy_updated')); }
        else { this.showToast(this.t('common.error'), 'err'); }
      } catch (e) { this.showToast(e.message, 'err'); }
      finally { this.dlpMatrixSaving = null; }
    },

    // ── DLP Regex Test ──────────────────────────────────────────
    async testDlpRegex() {
      if (!this.dlpTest.pattern.trim() || !this.dlpTest.sampleText.trim()) return;
      this.dlpTest.loading = true;
      this.dlpTest.result = null;
      try {
        const r = await this._mutFetch('/v1/admin/dlp/test', 'POST', { pattern: this.dlpTest.pattern, sample_text: this.dlpTest.sampleText });
        if (!r) return;
        this.dlpTest.result = await r.json();
      } catch (e) { this.dlpTest.result = { valid: false, error: { message: e.message } }; }
      finally { this.dlpTest.loading = false; }
    },

    async loadDlpStats() {
      this.dlpStats.loading = true;
      try {
        const r = await fetch(`/v1/admin/dlp/stats?days=${this.dlpStats.days}`, { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.dlpStats.stats = d.stats; this.dlpStats.total_hits = d.total_hits; }
      } catch (e) { console.error('loadDlpStats:', e); }
      finally { this.dlpStats.loading = false; }
    },

    async seedDlpRules() {
      if (!confirm(this.t('dlp_config.confirm_seed'))) return;
      this.dlpSeedLoading = true;
      try {
        const r = await this._mutFetch('/v1/admin/dlp/seed', 'POST', null);
        if (!r) return;
        const d = await r.json();
        if (r.ok) { this.showToast(this.t('dlp_config.seeded').replace('{n}', d.seeded_count)); await this.loadDlpRules(); }
      } catch (e) { this.showToast(e.message, 'err'); }
      finally { this.dlpSeedLoading = false; }
    },

    // ── Rate Limits ─────────────────────────────────────────────
    async loadRateLimitTiers() {
      this.rlTiers.loading = true;
      try {
        const r = await fetch('/v1/admin/rate-limits/tiers', { credentials: 'include' });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        if (r.ok) { const d = await r.json(); this.rlTiers.list = d.tiers; }
      } catch (e) { console.error('loadRateLimitTiers:', e); }
      finally { this.rlTiers.loading = false; }
    },

    startRlEdit(tier) { Object.assign(this.rlEdit, { tier: tier.tier, rpm: tier.rpm, tpd: tier.tpd, reason: '', error: null }); },
    cancelRlEdit() { this.rlEdit.tier = null; },

    async saveRlTier() {
      if (this.rlEdit.loading) return;
      this.rlEdit.loading = true;
      this.rlEdit.error = null;
      try {
        const r = await this._mutFetch('/v1/admin/rate-limits/tiers', 'PUT', { tier: this.rlEdit.tier, rpm: parseInt(this.rlEdit.rpm), tpd: parseInt(this.rlEdit.tpd), reason: this.rlEdit.reason.trim() || null });
        if (!r) return;
        if (r.status === 202) {
          const d = await r.json();
          this.showToast(d.message || this.t('approvals.pending_toast'), 'info');
          this.rlEdit.tier = null;
          this.loadPendingCount();
          await this.loadApprovals();
          return;
        }
        const d = await r.json();
        if (!r.ok) { this.rlEdit.error = d.detail?.error?.message || this.t('common.error'); return; }
        this.rlEdit.tier = null;
        this.showToast(this.t('rate_limits.tier_updated'));
        await this.loadRateLimitTiers();
      } catch (e) { this.rlEdit.error = e.message; }
      finally { this.rlEdit.loading = false; }
    },

    rlTierBadge(tier) { return tier === 'restricted' ? 'badge-warn' : tier === 'premium' ? 'badge-ok' : 'badge-info'; },

    // ── Rate Limit Client Overrides ─────────────────────────
    async loadRlOverrides() {
      this.rlOverrides.loading = true;
      try {
        const r = await fetch('/v1/admin/rate-limits/client-overrides', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.rlOverrides.list = d.overrides; }
      } catch (e) { console.error('loadRlOverrides:', e); }
      finally { this.rlOverrides.loading = false; }
    },

    openRlOverrideForm() {
      Object.assign(this.rlOverrideForm, { open: true, clientId: '', rpm: '', tpd: '', reason: '', loading: false, error: null });
    },

    closeRlOverrideForm() { this.rlOverrideForm.open = false; },

    async saveRlOverride() {
      if (this.rlOverrideForm.loading) return;
      this.rlOverrideForm.loading = true;
      this.rlOverrideForm.error = null;
      try {
        const body = {
          client_id: this.rlOverrideForm.clientId,
          rpm: this.rlOverrideForm.rpm !== '' ? parseInt(this.rlOverrideForm.rpm) : null,
          tpd: this.rlOverrideForm.tpd !== '' ? parseInt(this.rlOverrideForm.tpd) : null,
          reason: this.rlOverrideForm.reason.trim() || null,
        };
        const r = await this._mutFetch('/v1/admin/rate-limits/client-overrides', 'PUT', body);
        if (!r) return;
        const d = await r.json();
        if (!r.ok) { this.rlOverrideForm.error = d.detail?.error?.message || this.t('common.error'); return; }
        this.closeRlOverrideForm();
        this.showToast(this.t('rate_limits.override_saved'));
        await this.loadRlOverrides();
      } catch (e) { this.rlOverrideForm.error = e.message; }
      finally { this.rlOverrideForm.loading = false; }
    },

    async deleteRlOverride(clientId) {
      if (!confirm(this.t('rate_limits.confirm_delete_override'))) return;
      const r = await this._mutFetch(`/v1/admin/rate-limits/client-overrides/${clientId}`, 'DELETE', null);
      if (!r) return;
      if (r.ok) { this.showToast(this.t('rate_limits.override_deleted')); await this.loadRlOverrides(); }
      else { this.showToast(this.t('common.error'), 'err'); }
    },

    // ── Compliance ────────────────────────────────────────────
    async loadCompliance() {
      this.compliance.loading = true;
      try {
        const r = await fetch('/v1/admin/compliance/status', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.compliance.controls = d.controls; this.compliance.disclaimer = d.disclaimer; }
      } catch (e) { console.error('loadCompliance:', e); }
      finally { this.compliance.loading = false; }
    },

    complianceBadge(status) {
      if (status === 'active') return 'badge-ok';
      if (status === 'inactive') return 'badge-warn';
      return 'badge-neutral';
    },

    complianceIcon(status) {
      if (status === 'active') return '✓';
      if (status === 'inactive') return '!';
      return '—';
    },

    // ── Security Config ────────────────────────────────────────
    async loadSecurityConfig() {
      this.securityConfig.loading = true;
      try {
        const r = await fetch('/v1/admin/security/config', { credentials: 'include' });
        if (r.ok) {
          const d = await r.json();
          this.securityConfig.output_validator_mode = d.config.output_validator_mode.value;
          this.securityConfig.output_source = d.config.output_validator_mode.source;
          this.securityConfig.block_threshold = d.config.block_threshold.value;
          this.securityConfig.threshold_source = d.config.block_threshold.source;
          this.securityConfig.transparency_enabled = d.config.transparency_enabled?.value ?? false;
          this.securityConfig.transparency_mode = d.config.transparency_mode?.value ?? 'headers';
        }
      } catch (e) { console.error('loadSecurityConfig:', e); }
      finally { this.securityConfig.loading = false; }
    },

    startSecurityConfigEdit() {
      Object.assign(this.securityConfigEdit, {
        editing: true,
        output_validator_mode: this.securityConfig.output_validator_mode,
        block_threshold: this.securityConfig.block_threshold,
        reason: '', loading: false, error: null,
      });
    },

    cancelSecurityConfigEdit() { this.securityConfigEdit.editing = false; },

    // ── Transparency Config ────────────────────────────────────
    startTransparencyEdit() {
      Object.assign(this.transparencyEdit, {
        editing: true,
        enabled: this.securityConfig.transparency_enabled,
        mode: this.securityConfig.transparency_mode,
        loading: false, error: null,
      });
    },

    cancelTransparencyEdit() { this.transparencyEdit.editing = false; },

    async saveTransparencyConfig() {
      if (this.transparencyEdit.loading) return;
      this.transparencyEdit.loading = true;
      this.transparencyEdit.error = null;
      try {
        const r = await this._mutFetch('/v1/admin/security/config', 'PUT', {
          transparency_enabled: this.transparencyEdit.enabled,
          transparency_mode: this.transparencyEdit.mode,
        });
        if (!r) return;
        const d = await r.json();
        if (!r.ok) { this.transparencyEdit.error = d.detail?.error?.message || this.t('common.error'); return; }
        this.transparencyEdit.editing = false;
        this.showToast(this.t('security_config.transparency_updated'));
        await this.loadSecurityConfig();
      } catch (e) { this.transparencyEdit.error = e.message; }
      finally { this.transparencyEdit.loading = false; }
    },

    // ── DPIA Export ────────────────────────────────────────────
    async dpiaExport(format) {
      try {
        const r = await fetch(`/v1/admin/compliance/dpia-export?format=${format}`, { credentials: 'include' });
        if (!r.ok) { this.showToast(this.t('compliance.dpia_error')); return; }
        const blob = await r.blob();
        const disposition = r.headers.get('Content-Disposition') || '';
        const fnMatch = disposition.match(/filename="?([^"]+)"?/);
        const filename = fnMatch ? fnMatch[1] : `dpia-export.${format === 'markdown' ? 'md' : 'json'}`;
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = filename; a.click();
        URL.revokeObjectURL(url);
      } catch (e) { console.error('dpiaExport:', e); this.showToast(this.t('compliance.dpia_error')); }
    },

    async ropaExport(format) {
      try {
        const r = await fetch(`/v1/admin/compliance/ropa-export?format=${format}`, { credentials: 'include' });
        if (!r.ok) { this.showToast(this.t('compliance.ropa_error')); return; }
        const blob = await r.blob();
        const disposition = r.headers.get('Content-Disposition') || '';
        const fnMatch = disposition.match(/filename="?([^"]+)"?/);
        const filename = fnMatch ? fnMatch[1] : `ropa-export.${format === 'markdown' ? 'md' : 'json'}`;
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = filename; a.click();
        URL.revokeObjectURL(url);
      } catch (e) { console.error('ropaExport:', e); this.showToast(this.t('compliance.ropa_error')); }
    },

    async downloadFile(url, fallbackName) {
      try {
        const r = await fetch(url, { credentials: 'include' });
        if (!r.ok) { this.showToast('Download failed: ' + r.status); return; }
        const blob = await r.blob();
        const disposition = r.headers.get('Content-Disposition') || '';
        const fnMatch = disposition.match(/filename="?([^"]+)"?/);
        const filename = fnMatch ? fnMatch[1] : fallbackName;
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = filename;
        a.click();
        URL.revokeObjectURL(a.href);
      } catch (e) { console.error('downloadFile:', e); this.showToast('Download failed'); }
    },

    // ── DPA Register ──
    async loadDpaRecords() {
      this.dpaRecords.loading = true;
      try {
        const r = await fetch('/v1/admin/compliance/dpa-register', { credentials: 'include' });
        if (r.ok) this.dpaRecords.items = (await r.json()).items || [];
      } catch (e) { console.error('loadDpaRecords:', e); }
      finally { this.dpaRecords.loading = false; }
    },

    async deleteDpaRecord(id) {
      if (!confirm(this.t('compliance.dpa_delete_confirm'))) return;
      try {
        await this._mutFetch(`/v1/admin/compliance/dpa-register/${id}`, 'DELETE');
        this.loadDpaRecords();
        this.showToast(this.t('compliance.dpa_deleted'));
      } catch (e) { this.showToast(this.t('compliance.dpa_delete_error')); }
    },

    async createDpaRecord() {
      if (!this.dpaForm.provider_key) return;
      try {
        const body = { provider_key: this.dpaForm.provider_key };
        if (this.dpaForm.dpa_signed_date) body.dpa_signed_date = this.dpaForm.dpa_signed_date;
        if (this.dpaForm.dpa_document_url) body.dpa_document_url = this.dpaForm.dpa_document_url;
        if (this.dpaForm.scc_status !== 'not_required') { body.scc_required = true; body.scc_status = this.dpaForm.scc_status; }
        await this._mutFetch('/v1/admin/compliance/dpa-register', 'POST', body);
        this.dpaForm = { provider_key: '', dpa_signed_date: '', dpa_document_url: '', scc_status: 'not_required' };
        this.loadDpaRecords();
        this.showToast(this.t('compliance.dpa_created'));
      } catch (e) { this.showToast(this.t('compliance.dpa_create_error')); }
    },

    // ── DSAR ──
    async dsarLookup() {
      if (!this.dsarClientId.trim()) return;
      this.dsarLoading = true;
      this.dsarResult = null;
      try {
        const r = await fetch(`/v1/admin/compliance/dsar/${this.dsarClientId.trim()}`, { credentials: 'include' });
        if (r.ok) this.dsarResult = await r.json();
        else this.showToast('DSAR lookup failed: ' + r.status);
      } catch (e) { console.error('dsarLookup:', e); }
      finally { this.dsarLoading = false; }
    },

    async dsarLookupByEmail() {
      if (!this.dsarEmail.trim()) return;
      this.dsarLoading = true;
      this.dsarResult = null;
      try {
        const r = await fetch(`/v1/admin/compliance/dsar/by-email/${encodeURIComponent(this.dsarEmail.trim())}`, { credentials: 'include' });
        if (r.ok) this.dsarResult = await r.json();
        else this.showToast('DSAR lookup failed: ' + r.status);
      } catch (e) { console.error('dsarLookupByEmail:', e); }
      finally { this.dsarLoading = false; }
    },

    // ── NIS2 Playbook ──
    async verifyAuditIntegrity() {
      this.auditIntegrityLoading = true;
      this.auditIntegrity = null;
      try {
        const r = await fetch('/v1/admin/compliance/verify-hash-chain', { credentials: 'include' });
        if (r.ok) this.auditIntegrity = await r.json();
        else this.showToast('Verification failed: ' + r.status);
      } catch (e) { console.error('verifyAuditIntegrity:', e); }
      finally { this.auditIntegrityLoading = false; }
    },

    async loadPurposes() {
      this.purposes.loading = true;
      try {
        const r = await fetch('/v1/admin/compliance/processing-purposes', { credentials: 'include' });
        if (r.ok) this.purposes.items = (await r.json()).items || [];
      } catch (e) { console.error('loadPurposes:', e); }
      finally { this.purposes.loading = false; }
    },

    async createPurpose() {
      if (!this.purposeForm.purpose) return;
      try {
        const body = { purpose: this.purposeForm.purpose, lawful_basis: this.purposeForm.lawful_basis };
        if (this.purposeForm.retention_days) body.retention_days = parseInt(this.purposeForm.retention_days);
        await this._mutFetch('/v1/admin/compliance/processing-purposes', 'POST', body);
        this.purposeForm = { purpose: '', lawful_basis: 'legitimate_interest', retention_days: '' };
        this.loadPurposes();
        this.showToast(this.t('compliance.purposes_created'));
      } catch (e) { this.showToast(this.t('compliance.purposes_error')); }
    },

    async deletePurpose(id) {
      if (!confirm(this.t('compliance.purposes_delete_confirm'))) return;
      try {
        await this._mutFetch(`/v1/admin/compliance/processing-purposes/${id}`, 'DELETE');
        this.loadPurposes();
        this.showToast(this.t('compliance.purposes_deleted'));
      } catch (e) { this.showToast(this.t('compliance.purposes_error')); }
    },

    async downloadNis2Playbook() {
      try {
        const r = await fetch('/v1/admin/compliance/nis2-playbook', { credentials: 'include' });
        if (!r.ok) { this.showToast('Failed to load NIS2 playbook'); return; }
        const data = await r.json();
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = 'nis2-incident-playbook.json'; a.click();
        URL.revokeObjectURL(url);
      } catch (e) { console.error('downloadNis2Playbook:', e); }
    },

    switchComplianceSubTab(sub) {
      this.complianceSubTab = sub;
      if (sub === 'dpa' && this.dpaRecords.items.length === 0) this.loadDpaRecords();
      if (sub === 'purposes' && this.purposes.items.length === 0) this.loadPurposes();
      if (sub === 'dsar') {
        if (!this._clientsLoaded) { this._clientsLoaded = true; this.loadClients(); }
        if (this.dsarKnownUsers.length === 0) this.loadDsarUsers();
      }
    },

    async loadDsarUsers() {
      try {
        const r = await fetch('/v1/admin/dashboard/users', { credentials: 'include' });
        if (r.ok) this.dsarKnownUsers = (await r.json()).users || [];
      } catch (e) { /* non-critical */ }
    },

    async saveSecurityConfig() {
      if (this.securityConfigEdit.loading) return;
      this.securityConfigEdit.loading = true;
      this.securityConfigEdit.error = null;
      try {
        const r = await this._mutFetch('/v1/admin/security/config', 'PUT', {
          output_validator_mode: this.securityConfigEdit.output_validator_mode,
          block_threshold: this.securityConfigEdit.block_threshold,
          reason: this.securityConfigEdit.reason.trim() || null,
        });
        if (!r) return;
        if (r.status === 202) {
          const d = await r.json();
          this.showToast(d.message || this.t('approvals.pending_toast'), 'info');
          this.securityConfigEdit.editing = false;
          this.loadPendingCount();
          await this.loadApprovals();
          return;
        }
        const d = await r.json();
        if (!r.ok) { this.securityConfigEdit.error = d.detail?.error?.message || this.t('common.error'); return; }
        this.securityConfigEdit.editing = false;
        this.showToast(this.t('security_config.updated'));
        await this.loadSecurityConfig();
      } catch (e) { this.securityConfigEdit.error = e.message; }
      finally { this.securityConfigEdit.loading = false; }
    },

    // ── Alerting Config ────────────────────────────────────────
    async loadAlertingConfig() {
      this.alertingConfig.loading = true;
      try {
        const r = await fetch('/v1/admin/alerting/config', { credentials: 'include' });
        if (r.ok) {
          const d = await r.json();
          Object.assign(this.alertingConfig, d.config);
          if (d.config.webhook_urls) this.alertingConfig.webhook_urls = d.config.webhook_urls;
          if (d.config.format) this.alertingConfig.format = d.config.format;
        }
      } catch (e) { console.error('loadAlertingConfig:', e); }
      finally { this.alertingConfig.loading = false; }
    },

    startAlertingEdit() {
      Object.assign(this.alertingEdit, {
        editing: true, webhook_url: '', enabled_events: [...this.alertingConfig.enabled_events],
        reason: '', loading: false, error: null,
        webhook_urls: JSON.parse(JSON.stringify(this.alertingConfig.webhook_urls || {})),
        format: this.alertingConfig.format || 'json',
        auth_header: '',
      });
    },

    cancelAlertingEdit() { this.alertingEdit.editing = false; },

    async saveAlertingConfig() {
      if (this.alertingEdit.loading) return;
      this.alertingEdit.loading = true;
      this.alertingEdit.error = null;
      try {
        const body = { enabled_events: this.alertingEdit.enabled_events, reason: this.alertingEdit.reason.trim() || null, format: this.alertingEdit.format };
        if (this.alertingEdit.webhook_url.trim()) body.webhook_url = this.alertingEdit.webhook_url.trim();
        // Include auth header if provided (empty string clears existing value)
        if (this.alertingEdit.auth_header.trim() !== '') body.auth_header = this.alertingEdit.auth_header.trim();
        // Include per-event webhook URLs (filter out empty values)
        const urls = {};
        for (const [k, v] of Object.entries(this.alertingEdit.webhook_urls)) {
          if (v && v.trim()) urls[k] = v.trim();
        }
        if (Object.keys(urls).length > 0) body.webhook_urls = urls;
        const r = await this._mutFetch('/v1/admin/alerting/config', 'PUT', body);
        if (!r) return;
        const d = await r.json();
        if (!r.ok) { this.alertingEdit.error = d.detail?.error?.message || this.t('common.error'); return; }
        this.alertingEdit.editing = false;
        this.showToast(this.t('alerting.updated'));
        await this.loadAlertingConfig();
      } catch (e) { this.alertingEdit.error = e.message; }
      finally { this.alertingEdit.loading = false; }
    },

    async testAlert() {
      const r = await this._mutFetch('/v1/admin/alerting/test', 'POST', null);
      if (!r) return;
      const d = await r.json();
      this.showToast(d.result?.success ? this.t('alerting.test_ok') : (this.t('alerting.test_fail') + ': ' + (d.result?.error || '')), d.result?.success ? 'ok' : 'err');
    },

    async testAlertEvent(eventType) {
      this.alertingTestLoading = eventType;
      try {
        const r = await this._mutFetch('/v1/admin/alerting/test', 'POST', { event_type: eventType });
        if (!r) return;
        const d = await r.json();
        this.showToast(d.result?.success ? this.t('alerting.test_ok') : (this.t('alerting.test_fail') + ': ' + (d.result?.error || '')), d.result?.success ? 'ok' : 'err');
      } catch (e) { this.showToast(e.message, 'err'); }
      finally { this.alertingTestLoading = null; }
    },

    _alertingEventTypes() {
      return ['__default__', 'dlp_block_secrets', 'dlp_block_financial', 'dlp_block_any', 'security_block', 'output_block', 'approval_created', 'auth_failure', 'rate_limit_exhaustion', 'config_change'];
    },

    // ── Alert Rules ─────────────────────────────────────────────
    async loadAlertRules() {
      this.alertRules.loading = true;
      try {
        const r = await fetch('/v1/admin/alerting/rules', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.alertRules.list = d.rules || []; }
      } catch (e) { console.error('loadAlertRules:', e); }
      finally { this.alertRules.loading = false; }
    },

    openAlertRuleDrawer(mode, rule) {
      this.alertRuleDrawer.mode = mode;
      this.alertRuleDrawer.error = null;
      this.alertRuleDrawer.loading = false;
      if (mode === 'edit' && rule) {
        this.alertRuleDrawer.ruleId = rule.id;
        this.alertRuleDrawer.name = rule.name || '';
        this.alertRuleDrawer.description = rule.description || '';
        this.alertRuleDrawer.severity = rule.severity || 'medium';
        this.alertRuleDrawer.condition_type = rule.condition_type || 'per_request';
        this.alertRuleDrawer.conditions = rule.conditions && rule.conditions.length
          ? rule.conditions.map(c => ({ field: c.field, operator: c.operator, value: String(c.value ?? '') }))
          : [{ field: 'model_requested', operator: 'eq', value: '' }];
        this.alertRuleDrawer.webhook_url = rule.webhook_url || '';
        this.alertRuleDrawer.reason = '';
      } else {
        this.alertRuleDrawer.ruleId = null;
        this.alertRuleDrawer.name = '';
        this.alertRuleDrawer.description = '';
        this.alertRuleDrawer.severity = 'medium';
        this.alertRuleDrawer.condition_type = 'per_request';
        this.alertRuleDrawer.conditions = [{ field: 'model_requested', operator: 'eq', value: '' }];
        this.alertRuleDrawer.webhook_url = '';
        this.alertRuleDrawer.reason = '';
      }
      this.alertRuleDrawer.open = true;
    },

    closeAlertRuleDrawer() { this.alertRuleDrawer.open = false; },

    async saveAlertRule() {
      if (this.alertRuleDrawer.loading) return;
      this.alertRuleDrawer.loading = true;
      this.alertRuleDrawer.error = null;
      try {
        const conditions = this.alertRuleDrawer.conditions.map(c => {
          const val = this._alertFieldType(c.field) === 'int' ? (parseInt(c.value) || 0) : c.value;
          return { field: c.field, operator: c.operator, value: val };
        });
        const body = {
          name: this.alertRuleDrawer.name.trim(),
          description: this.alertRuleDrawer.description.trim() || null,
          severity: this.alertRuleDrawer.severity,
          condition_type: this.alertRuleDrawer.condition_type,
          conditions,
          webhook_url: this.alertRuleDrawer.webhook_url.trim() || null,
          reason: this.alertRuleDrawer.reason.trim() || null,
        };
        const r = this.alertRuleDrawer.mode === 'edit'
          ? await this._mutFetch(`/v1/admin/alerting/rules/${this.alertRuleDrawer.ruleId}`, 'PUT', body)
          : await this._mutFetch('/v1/admin/alerting/rules', 'POST', body);
        if (!r) return;
        const data = await r.json();
        if (!r.ok) { this.alertRuleDrawer.error = data.detail?.error?.message || data.error?.message || this.t('common.error'); return; }
        this.closeAlertRuleDrawer();
        this.showToast(this.alertRuleDrawer.mode === 'edit' ? this.t('alert_rules.updated') : this.t('alert_rules.created'));
        await this.loadAlertRules();
      } catch (e) { this.alertRuleDrawer.error = e.message; }
      finally { this.alertRuleDrawer.loading = false; }
    },

    async deleteAlertRule(id) {
      if (!confirm(this.t('alert_rules.confirm_delete'))) return;
      const r = await this._mutFetch(`/v1/admin/alerting/rules/${id}`, 'DELETE', null);
      if (!r) return;
      if (r.ok) { this.showToast(this.t('alert_rules.deleted')); await this.loadAlertRules(); }
      else { this.showToast(this.t('common.error'), 'err'); }
    },

    async testAlertRule(id) {
      const r = await this._mutFetch(`/v1/admin/alerting/rules/${id}/test`, 'POST', null);
      if (!r) return;
      const d = await r.json();
      this.showToast(d.success ? this.t('alert_rules.test_sent') : (this.t('alerting.test_fail') + ': ' + (d.error || '')), d.success ? 'ok' : 'err');
    },

    addAlertCondition() {
      this.alertRuleDrawer.conditions.push({ field: 'model_requested', operator: 'eq', value: '' });
    },

    removeAlertCondition(index) {
      this.alertRuleDrawer.conditions.splice(index, 1);
    },

    _alertFieldType(field) {
      const intFields = ['total_tokens', 'prompt_tokens', 'completion_tokens', 'hour_of_day', 'latency_ms'];
      return intFields.includes(field) ? 'int' : 'string';
    },

    getOperatorsForField(field) {
      if (this._alertFieldType(field) === 'int') {
        return [
          { value: 'eq',  label: '= (eq)' },
          { value: 'gt',  label: '> (gt)' },
          { value: 'gte', label: '>= (gte)' },
          { value: 'lt',  label: '< (lt)' },
          { value: 'lte', label: '<= (lte)' },
        ];
      }
      return [
        { value: 'eq',       label: '= (eq)' },
        { value: 'neq',      label: '!= (neq)' },
        { value: 'contains', label: 'contains' },
      ];
    },

    alertSeverityBadge(severity) {
      if (severity === 'critical') return 'badge-red';
      if (severity === 'high')     return 'badge-warn';
      if (severity === 'medium')   return 'badge-yellow';
      return 'badge-neutral';
    },

    // ── Audit Log ───────────────────────────────────────────────
    async loadAuditLog(append) {
      this.audit.loading = true;
      try {
        const p = new URLSearchParams();
        p.set('limit', '50');
        if (this.audit.entityTypeFilter) p.set('entity_type', this.audit.entityTypeFilter);
        if (append && this.audit.nextCursor) p.set('cursor', this.audit.nextCursor);
        const r = await fetch(`/v1/admin/audit/config-changes?${p}`, { credentials: 'include' });
        if (r.status === 401) { window.location.href = '/oauth2/start?rd=' + encodeURIComponent(window.location.pathname + window.location.hash); return; }
        if (r.ok) {
          const d = await r.json();
          this.audit.data = append ? this.audit.data.concat(d.changes) : d.changes;
          this.audit.total = d.total;
          this.audit.nextCursor = d.next_cursor;
          this.audit.hasMore = !!d.next_cursor;
        }
      } catch (e) { console.error('loadAuditLog:', e); }
      finally { this.audit.loading = false; }
    },

    auditActionBadge(action) {
      if (action === 'create') return 'badge-ok';
      if (action === 'update') return 'badge-info';
      if (action === 'delete') return 'badge-err';
      return 'badge-neutral';
    },

    auditEntityLabel(type) {
      return { dlp_rule: 'DLP Rule', dlp_policy_override: 'DLP Policy', rate_limit_tier: 'Rate Limit Tier' }[type] || type;
    },

    fmtChanges(changes) {
      if (!changes || typeof changes !== 'object') return '';
      return Object.entries(changes).map(([k, v]) => {
        if (v && typeof v === 'object' && 'old' in v && 'new' in v) return k + ': ' + v.old + ' → ' + v.new;
        return k + ': ' + JSON.stringify(v);
      }).join(', ');
    },

    fmtTimeFull(iso) {
      if (!iso) return '';
      const d = new Date(iso);
      return d.toLocaleDateString(this.lang === 'cs' ? 'cs-CZ' : 'en-GB', { day: '2-digit', month: '2-digit', year: 'numeric' }) + ' ' + d.toLocaleTimeString(this.lang === 'cs' ? 'cs-CZ' : 'en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    },

    // ── Providers ────────────────────────────────────────────
    async loadProviders() {
      this.providers.loading = true;
      try {
        const r = await fetch('/v1/admin/providers', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.providers.list = d.providers || []; }
      } catch (e) { console.error('loadProviders:', e); }
      finally { this.providers.loading = false; }
    },

    openProviderDrawer(provider) {
      this.providerDrawer.error = null;
      this.providerDrawer.loading = false;
      this.providerDrawer.key = provider.provider_key;
      this.providerDrawer.display_name = provider.display_name || '';
      this.providerDrawer.provider_type = provider.provider_type || 'cloud';
      this.providerDrawer.data_region = provider.data_region || 'unknown';
      this.providerDrawer.hosting_entity = provider.hosting_entity || '';
      this.providerDrawer.data_processing_location = provider.data_processing_location || '';
      this.providerDrawer.compliance_certs = Array.isArray(provider.compliance_certs) ? provider.compliance_certs.join(', ') : '';
      this.providerDrawer.sla_url = provider.sla_url || '';
      this.providerDrawer.exit_strategy_notes = provider.exit_strategy_notes || '';
      this.providerDrawer.reason = '';
      this.providerDrawer.open = true;
    },

    closeProviderDrawer() { this.providerDrawer.open = false; },

    async saveProvider() {
      if (this.providerDrawer.loading) return;
      this.providerDrawer.loading = true;
      this.providerDrawer.error = null;
      try {
        const certs = this.providerDrawer.compliance_certs.split(',').map(s => s.trim()).filter(Boolean);
        const body = {
          display_name: this.providerDrawer.display_name.trim(),
          provider_type: this.providerDrawer.provider_type,
          data_region: this.providerDrawer.data_region,
          hosting_entity: this.providerDrawer.hosting_entity.trim() || null,
          data_processing_location: this.providerDrawer.data_processing_location.trim() || null,
          compliance_certs: certs,
          sla_url: this.providerDrawer.sla_url.trim() || null,
          exit_strategy_notes: this.providerDrawer.exit_strategy_notes.trim() || null,
          reason: this.providerDrawer.reason.trim() || null,
        };
        const r = await this._mutFetch(`/v1/admin/providers/${this.providerDrawer.key}`, 'PUT', body);
        if (!r) return;
        const d = await r.json();
        if (!r.ok) { this.providerDrawer.error = d.detail?.error?.message || d.error?.message || this.t('common.error'); return; }
        this.closeProviderDrawer();
        this.showToast(this.t('providers.updated'));
        await this.loadProviders();
      } catch (e) { this.providerDrawer.error = e.message; }
      finally { this.providerDrawer.loading = false; }
    },

    async exportProviders() {
      try {
        const r = await fetch('/v1/admin/providers/export', { credentials: 'include' });
        if (!r.ok) { this.showToast(this.t('common.error'), 'err'); return; }
        const blob = await r.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'providers-export.json';
        a.click();
        URL.revokeObjectURL(url);
      } catch (e) { this.showToast(e.message, 'err'); }
    },

    providerRegionBadge(region) {
      if (region === 'EU') return 'badge-ok';
      if (region === 'US') return 'badge-warn';
      if (region === 'local') return 'badge-info';
      return 'badge-neutral';
    },

    providerTypeBadge(type) {
      return type === 'cloud' ? 'badge-info' : 'badge-ok';
    },

    // ── MCP Governance ────────────────────────────────────────
    async loadMcpServers() {
      this.mcpServers.loading = true;
      try {
        const r = await fetch('/v1/admin/mcp/servers', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.mcpServers.list = d.servers || []; }
      } catch (e) { console.error('loadMcpServers:', e); }
      finally { this.mcpServers.loading = false; }
    },

    openMcpServerDrawer(server) {
      this.mcpServerDrawer.error = null;
      this.mcpServerDrawer.loading = false;
      if (server) {
        this.mcpServerDrawer.mode = 'edit';
        this.mcpServerDrawer.id = server.id;
        this.mcpServerDrawer.name = server.name || '';
        this.mcpServerDrawer.url = server.url || '';
        this.mcpServerDrawer.transport = server.transport || 'http';
        this.mcpServerDrawer.trust_level = server.trust_level || 'internal';
        this.mcpServerDrawer.data_classification = server.data_classification || '';
        this.mcpServerDrawer.owner = server.owner || '';
      } else {
        this.mcpServerDrawer.mode = 'create';
        this.mcpServerDrawer.id = null;
        this.mcpServerDrawer.name = '';
        this.mcpServerDrawer.url = '';
        this.mcpServerDrawer.transport = 'http';
        this.mcpServerDrawer.trust_level = 'internal';
        this.mcpServerDrawer.data_classification = '';
        this.mcpServerDrawer.owner = '';
      }
      this.mcpServerDrawer.reason = '';
      this.mcpServerDrawer.open = true;
    },

    closeMcpServerDrawer() { this.mcpServerDrawer.open = false; },

    async saveMcpServer() {
      if (this.mcpServerDrawer.loading) return;
      this.mcpServerDrawer.loading = true;
      this.mcpServerDrawer.error = null;
      try {
        const body = {
          name: this.mcpServerDrawer.name.trim(),
          url: this.mcpServerDrawer.url.trim(),
          transport: this.mcpServerDrawer.transport,
          trust_level: this.mcpServerDrawer.trust_level,
          data_classification: this.mcpServerDrawer.data_classification.trim() || null,
          owner: this.mcpServerDrawer.owner.trim() || null,
          reason: this.mcpServerDrawer.reason.trim() || null,
        };
        const isEdit = this.mcpServerDrawer.mode === 'edit';
        const url = isEdit ? `/v1/admin/mcp/servers/${this.mcpServerDrawer.id}` : '/v1/admin/mcp/servers';
        const method = isEdit ? 'PUT' : 'POST';
        const r = await this._mutFetch(url, method, body);
        if (!r) return;
        const d = await r.json();
        if (!r.ok) { this.mcpServerDrawer.error = d.detail?.error?.message || d.error?.message || d.detail || this.t('common.error'); return; }
        this.closeMcpServerDrawer();
        this.showToast(isEdit ? this.t('mcp.server_updated') : this.t('mcp.server_created'));
        await this.loadMcpServers();
      } catch (e) { this.mcpServerDrawer.error = e.message; }
      finally { this.mcpServerDrawer.loading = false; }
    },

    async deleteMcpServer() {
      if (!confirm(this.t('mcp.confirm_delete_server'))) return;
      this.mcpServerDrawer.loading = true;
      try {
        const r = await this._mutFetch(`/v1/admin/mcp/servers/${this.mcpServerDrawer.id}`, 'DELETE');
        if (!r) return;
        if (r.ok) {
          this.closeMcpServerDrawer();
          this.showToast(this.t('mcp.server_deleted'));
          await this.loadMcpServers();
        } else {
          const d = await r.json();
          this.mcpServerDrawer.error = d.detail?.error?.message || d.error?.message || this.t('common.error');
        }
      } catch (e) { this.mcpServerDrawer.error = e.message; }
      finally { this.mcpServerDrawer.loading = false; }
    },

    mcpTrustBadge(level) {
      if (level === 'internal') return 'badge-ok';
      if (level === 'external') return 'badge-warn';
      return 'badge-neutral';
    },

    mcpHealthBadge(status) {
      if (status === 'healthy') return 'badge-ok';
      if (status === 'unreachable') return 'badge-err';
      return 'badge-neutral';
    },

    // MCP Policies
    async loadMcpPolicies() {
      this.mcpPolicies.loading = true;
      try {
        const r = await fetch('/v1/admin/mcp/policies', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.mcpPolicies.list = d.policies || []; }
      } catch (e) { console.error('loadMcpPolicies:', e); }
      finally { this.mcpPolicies.loading = false; }
    },

    openMcpPolicyDrawer(policy) {
      this.mcpPolicyDrawer.error = null;
      this.mcpPolicyDrawer.loading = false;
      if (policy) {
        this.mcpPolicyDrawer.mode = 'edit';
        this.mcpPolicyDrawer.id = policy.id;
        this.mcpPolicyDrawer.server_id = policy.server_id || '';
        this.mcpPolicyDrawer.tool_name = policy.tool_name || '';
        this.mcpPolicyDrawer.client_id = policy.client_id || '';
        this.mcpPolicyDrawer.action = policy.action || 'allow';
      } else {
        this.mcpPolicyDrawer.mode = 'create';
        this.mcpPolicyDrawer.id = null;
        this.mcpPolicyDrawer.server_id = '';
        this.mcpPolicyDrawer.tool_name = '';
        this.mcpPolicyDrawer.client_id = '';
        this.mcpPolicyDrawer.action = 'allow';
      }
      this.mcpPolicyDrawer.reason = '';
      this.mcpPolicyDrawer.open = true;
    },

    closeMcpPolicyDrawer() { this.mcpPolicyDrawer.open = false; },

    async saveMcpPolicy() {
      if (this.mcpPolicyDrawer.loading) return;
      this.mcpPolicyDrawer.loading = true;
      this.mcpPolicyDrawer.error = null;
      try {
        const body = {
          server_id: this.mcpPolicyDrawer.server_id || null,
          tool_name: this.mcpPolicyDrawer.tool_name.trim() || null,
          client_id: this.mcpPolicyDrawer.client_id || null,
          action: this.mcpPolicyDrawer.action,
          reason: this.mcpPolicyDrawer.reason.trim() || null,
        };
        const isEdit = this.mcpPolicyDrawer.mode === 'edit';
        const url = isEdit ? `/v1/admin/mcp/policies/${this.mcpPolicyDrawer.id}` : '/v1/admin/mcp/policies';
        const method = isEdit ? 'PUT' : 'POST';
        const r = await this._mutFetch(url, method, body);
        if (!r) return;
        const d = await r.json();
        if (!r.ok) { this.mcpPolicyDrawer.error = d.detail?.error?.message || d.error?.message || d.detail || this.t('common.error'); return; }
        this.closeMcpPolicyDrawer();
        this.showToast(isEdit ? this.t('mcp.policy_updated') : this.t('mcp.policy_created'));
        await this.loadMcpPolicies();
      } catch (e) { this.mcpPolicyDrawer.error = e.message; }
      finally { this.mcpPolicyDrawer.loading = false; }
    },

    async deleteMcpPolicy() {
      if (!confirm(this.t('mcp.confirm_delete_policy'))) return;
      this.mcpPolicyDrawer.loading = true;
      try {
        const r = await this._mutFetch(`/v1/admin/mcp/policies/${this.mcpPolicyDrawer.id}`, 'DELETE');
        if (!r) return;
        if (r.ok) {
          this.closeMcpPolicyDrawer();
          this.showToast(this.t('mcp.policy_deleted'));
          await this.loadMcpPolicies();
        } else {
          const d = await r.json();
          this.mcpPolicyDrawer.error = d.detail?.error?.message || d.error?.message || this.t('common.error');
        }
      } catch (e) { this.mcpPolicyDrawer.error = e.message; }
      finally { this.mcpPolicyDrawer.loading = false; }
    },

    mcpActionBadge(action) {
      if (action === 'allow') return 'badge-ok';
      if (action === 'block') return 'badge-err';
      return 'badge-neutral';
    },

    mcpServerName(serverId) {
      const s = this.mcpServers.list.find(x => x.id === serverId);
      return s ? s.name : serverId || '—';
    },

    // MCP Dashboard
    async loadMcpDashboard(days) {
      if (days !== undefined) this.mcpDashDays = days;
      this.mcpDash.loading = true;
      try {
        const r = await fetch(`/v1/admin/mcp/stats?days=${this.mcpDashDays}`, { credentials: 'include' });
        if (r.ok) {
          const d = await r.json();
          this.mcpDash.summary = d.summary || {};
          this.mcpDash.by_server = d.by_server || [];
          this.mcpDash.top_blocked = d.top_blocked || [];
        }
      } catch (e) { console.error('loadMcpDashboard:', e); }
      finally { this.mcpDash.loading = false; }
    },

    // ── Approvals ───────────────────────────────────────────
    async loadApprovals() {
      this.approvals.loading = true;
      try {
        const r = await fetch('/v1/admin/approvals', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.approvals.list = d.requests; }
      } catch (e) { console.error('loadApprovals:', e); }
      finally { this.approvals.loading = false; }
    },

    async loadPendingCount() {
      try {
        const r = await fetch('/v1/admin/approvals/pending-count', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); this.approvals.pendingCount = d.pending_count; }
      } catch (e) { /* silent */ }
    },

    async approveRequest(id) {
      const comment = prompt(this.t('approvals.comment_prompt'));
      if (comment === null) return;
      const r = await this._mutFetch(`/v1/admin/approvals/${id}/approve`, 'POST', { comment: comment || null });
      if (!r) return;
      const d = await r.json();
      if (r.status === 403) { this.showToast(d.detail?.error?.message || this.t('common.error'), 'err'); return; }
      if (r.status === 409) { this.showToast(d.detail?.error?.message || this.t('common.error'), 'err'); return; }
      if (r.ok) { this.showToast(this.t('approvals.approved')); await this.loadApprovals(); this.loadPendingCount(); }
    },

    async rejectRequest(id) {
      const comment = prompt(this.t('approvals.comment_prompt'));
      if (comment === null) return;
      const r = await this._mutFetch(`/v1/admin/approvals/${id}/reject`, 'POST', { comment: comment || null });
      if (!r) return;
      if (r.ok) { this.showToast(this.t('approvals.rejected')); await this.loadApprovals(); this.loadPendingCount(); }
    },

    approvalStatusBadge(status) {
      if (status === 'pending') return 'badge-warn';
      if (status === 'approved') return 'badge-ok';
      if (status === 'rejected') return 'badge-err';
      return 'badge-neutral';
    },
  }));
});
