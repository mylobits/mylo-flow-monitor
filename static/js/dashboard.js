  function openSettingsModal() {
    applyUISettings(true);
    const modal = document.getElementById('settings-modal');
    if (!modal) return;
    modal.classList.remove('panel-hidden');
    refreshThreatIntelConfig();
    refreshAppSettings();
  }

  function closeSettingsModal() {
    const modal = document.getElementById('settings-modal');
    if (!modal) return;
    modal.classList.add('panel-hidden');
  }

  function onSettingsBackdrop(ev) {
    if (ev.target && ev.target.id === 'settings-modal') closeSettingsModal();
  }

  function openIntelModal(initialIp = '') {
    const modal = document.getElementById('intel-modal');
    if (!modal) return;
    const input = document.getElementById('intel-ip-input');
    if (input && initialIp) input.value = initialIp;
    modal.classList.remove('panel-hidden');
    if (input) input.focus();
  }

  function closeIntelModal() {
    const modal = document.getElementById('intel-modal');
    if (!modal) return;
    modal.classList.add('panel-hidden');
  }

  function onIntelBackdrop(ev) {
    if (ev.target && ev.target.id === 'intel-modal') closeIntelModal();
  }

  let currentNodeOverrideCtx = null;

  function isIpNodeId(nodeId) {
    return String(nodeId || '').startsWith('ip:');
  }

  function isInterfaceNodeId(nodeId) {
    const s = String(nodeId || '');
    return s.startsWith('if:') || s.startsWith('ifin:') || s.startsWith('ifout:');
  }

  function subnetKeyFromIp(ip) {
    const s = String(ip || '').trim();
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(s);
    if (!m) return '';
    return `subnet:${m[1]}.${m[2]}.${m[3]}.0/24`;
  }

  function interfaceKeyFromNode(nodeLike) {
    const node = nodeLike || {};
    const id = String(node.id || '');
    const parts = id.split(':');
    if (id.startsWith('if:') && parts.length >= 3) {
      return `exporter:${parts[1]}:if:${parts[2]}`;
    }
    if ((id.startsWith('ifin:') || id.startsWith('ifout:')) && parts.length >= 3) {
      return `exporter:${parts[1]}:if:${parts[2]}`;
    }
    const idx = Number(node.meta?.ifIndex || node.ifIndex || 0);
    const exp = String(node.meta?.exporter_ip || node.exporter_ip || node.meta?.sample?.exporter_ip || '').trim();
    if (idx > 0 && exp) return `exporter:${exp}:if:${idx}`;
    return '';
  }

  function destinationKeyFromNode(nodeLike) {
    const node = nodeLike || {};
    const ip = nodeIpFromId(node.id, node.label);
    if (ip) return `ip:${ip}`;
    const asn = String(node.meta?.asn || '').trim();
    if (asn) return `asn:${asn}`;
    return '';
  }

  function correctionKeyFromScope(ctx, scopeName) {
    const scope = String(scopeName || 'node').trim().toLowerCase();
    if (!ctx) return '';
    if (scope === 'interface') return interfaceKeyFromNode(ctx) || '';
    if (scope === 'destination') return destinationKeyFromNode(ctx) || (ctx.ip ? `ip:${ctx.ip}` : '');
    if (scope === 'ip' && ctx.ip) return `ip:${ctx.ip}`;
    if (scope === 'subnet' && ctx.ip) return subnetKeyFromIp(ctx.ip);
    return `node:${ctx.id}`;
  }

  function correctionCandidatesForNode(node) {
    const id = String(node?.id || '');
    const label = String(node?.label || '');
    const ip = nodeIpFromId(id, label);
    const out = [];
    // Deterministic precedence:
    // 1) node/interface exact override
    // 2) ip/destination override
    // 3) subnet override
    // 4) detected defaults (no override)
    const ifKey = interfaceKeyFromNode(node);
    if (ifKey) out.push(ifKey);
    out.push(`node:${id}`);
    const destKey = destinationKeyFromNode(node);
    if (destKey) out.push(destKey);
    else if (ip) out.push(`ip:${ip}`);
    const sub = subnetKeyFromIp(ip);
    if (sub) out.push(sub);
    return out;
  }

  function resolveNodeCorrection(node) {
    const keys = correctionCandidatesForNode(node);
    for (const k of keys) {
      const hit = nodeCorrections[k];
      if (hit && typeof hit === 'object') return hit;
    }
    return null;
  }

  async function refreshNodeCorrections() {
    try {
      const res = await fetch('/api/topology/node-overrides?limit=10000');
      const js = await res.json();
      const items = Array.isArray(js?.items) ? js.items : [];
      const byKey = {};
      items.forEach((it) => {
        const k = String(it?.key || '').trim();
        if (k) byKey[k] = it;
      });
      nodeCorrections = byKey;
      renderCorrectionsManager();
      if (currentViewMode === 'DIAGRAM') renderDiagram();
    } catch {}
  }

  async function persistNodeCorrection(payload) {
    const res = await fetch('/api/topology/node-overrides', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload || {})
    });
    const js = await res.json();
    if (js?.ok) {
      await refreshNodeCorrections();
      return true;
    }
    return false;
  }

  async function deleteNodeCorrection(key) {
    const k = String(key || '').trim();
    if (!k) return false;
    const res = await fetch(`/api/topology/node-overrides?key=${encodeURIComponent(k)}`, {
      method: 'DELETE'
    });
    const js = await res.json();
    if (js?.ok) {
      await refreshNodeCorrections();
      return true;
    }
    return false;
  }

  function openCorrectionsManager() {
    const modal = document.getElementById('corrections-modal');
    if (!modal) return;
    modal.classList.remove('panel-hidden');
    refreshNodeCorrections();
    renderCorrectionsManager();
  }

  function closeCorrectionsManager() {
    const modal = document.getElementById('corrections-modal');
    if (!modal) return;
    modal.classList.add('panel-hidden');
  }

  function onCorrectionsBackdrop(ev) {
    if (ev.target && ev.target.id === 'corrections-modal') closeCorrectionsManager();
  }

  function filteredCorrectionsItems() {
    const search = String(document.getElementById('corr-mgr-search')?.value || '').trim().toLowerCase();
    const filter = String(document.getElementById('corr-mgr-filter')?.value || '').trim().toLowerCase();
    return Object.values(nodeCorrections || {})
      .filter((it) => {
        const typ = String(it?.entity_type || '').toLowerCase();
        if (filter && typ !== filter) return false;
        if (!search) return true;
        const hay = `${it?.key || ''} ${it?.custom_label || ''} ${it?.notes || ''} ${it?.custom_role || ''} ${it?.custom_zone || ''}`.toLowerCase();
        return hay.includes(search);
      })
      .sort((a, b) => String(b?.updated_at || '').localeCompare(String(a?.updated_at || '')));
  }

  function renderCorrectionsManager() {
    const body = document.getElementById('corr-mgr-body');
    if (!body) return;
    const rows = filteredCorrectionsItems();
    body.innerHTML = rows.map((it) => {
      const k = String(it.key || '');
      const q = encodeURIComponent(k);
      const lbl = String(it.custom_label || '-');
      const rz = `${String(it.custom_role || '-')} / ${String(it.custom_zone || '-')}`;
      return `<tr>
        <td style="padding:6px;border-top:1px solid rgba(0,255,65,.12);">${shortLabel(k, 60)}</td>
        <td style="padding:6px;border-top:1px solid rgba(0,255,65,.12);">${it.entity_type || '-'}</td>
        <td style="padding:6px;border-top:1px solid rgba(0,255,65,.12);">${shortLabel(lbl, 40)}</td>
        <td style="padding:6px;border-top:1px solid rgba(0,255,65,.12);">${shortLabel(rz, 40)}</td>
        <td style="padding:6px;border-top:1px solid rgba(0,255,65,.12);">${it.hidden ? 'yes' : 'no'}</td>
        <td style="padding:6px;border-top:1px solid rgba(0,255,65,.12);">${it.updated_at || '-'}</td>
        <td style="padding:6px;border-top:1px solid rgba(0,255,65,.12);">
          <button class="btn-control" style="padding:2px 6px;" onclick="editCorrectionByKey('${q}')">Edit</button>
          <button class="btn-control" style="padding:2px 6px;" onclick="removeCorrectionByKey('${q}')">Delete</button>
        </td>
      </tr>`;
    }).join('');
    const st = document.getElementById('corr-mgr-status');
    if (st) st.innerText = `items=${rows.length}`;
  }

  async function editCorrectionByKey(encodedKey) {
    const key = decodeURIComponent(String(encodedKey || ''));
    const cur = nodeCorrections[key];
    if (!cur) return;
    const label = prompt('Custom label', String(cur.custom_label || ''));
    if (label === null) return;
    const role = prompt('Custom role (blank=auto)', String(cur.custom_role || ''));
    if (role === null) return;
    const zone = prompt('Custom zone (blank=auto)', String(cur.custom_zone || ''));
    if (zone === null) return;
    const notes = prompt('Notes', String(cur.notes || ''));
    if (notes === null) return;
    const hiddenAns = prompt('Hidden? yes/no', cur.hidden ? 'yes' : 'no');
    if (hiddenAns === null) return;
    await persistNodeCorrection({
      ...cur,
      key,
      custom_label: String(label || '').trim(),
      custom_role: String(role || '').trim(),
      custom_zone: String(zone || '').trim(),
      notes: String(notes || '').trim(),
      hidden: String(hiddenAns || '').trim().toLowerCase().startsWith('y'),
      changed_by: 'ui-user',
    });
    renderCorrectionsManager();
  }

  async function removeCorrectionByKey(encodedKey) {
    const key = decodeURIComponent(String(encodedKey || ''));
    if (!key) return;
    const ok = confirm(`Delete correction ${key}?`);
    if (!ok) return;
    await deleteNodeCorrection(key);
    renderCorrectionsManager();
  }

  async function exportCorrectionsJson() {
    try {
      const res = await fetch('/api/topology/node-overrides/export?limit=50000');
      const js = await res.json();
      const blob = new Blob([JSON.stringify(js, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `mylo_node_overrides_${Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      const st = document.getElementById('corr-mgr-status');
      if (st) st.innerText = `exported=${js?.count ?? 0}`;
    } catch {
      const st = document.getElementById('corr-mgr-status');
      if (st) st.innerText = 'export failed';
    }
  }

  async function importCorrectionsJson(mode = 'merge') {
    const raw = String(document.getElementById('corr-import-json')?.value || '').trim();
    if (!raw) return;
    try {
      const js = JSON.parse(raw);
      const items = Array.isArray(js?.items) ? js.items : [];
      const res = await fetch('/api/topology/node-overrides/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: String(mode || 'merge').toLowerCase() === 'replace' ? 'replace' : 'merge',
          changed_by: 'ui-import',
          items,
        })
      });
      const out = await res.json();
      await refreshNodeCorrections();
      const st = document.getElementById('corr-mgr-status');
      if (st) st.innerText = `import upserted=${out?.upserted ?? 0} errors=${(out?.errors || []).length}`;
      if (currentViewMode === 'DIAGRAM') renderDiagram();
    } catch {
      const st = document.getElementById('corr-mgr-status');
      if (st) st.innerText = 'import failed (invalid JSON)';
    }
  }

  function openNodeOverrideModal(node) {
    const modal = document.getElementById('node-override-modal');
    if (!modal || !node) return;
    const ip = nodeIpFromId(node.id, node.label);
    const detected = (node.meta && node.meta.detected && typeof node.meta.detected === 'object')
      ? node.meta.detected
      : { label: node.label, role: node.role, zone: node.zone };
    currentNodeOverrideCtx = { id: node.id, ip, role: node.role, zone: node.zone, label: node.label || node.id, detected };
    document.getElementById('node-ovr-node').innerText = currentNodeOverrideCtx.label;
    document.getElementById('node-ovr-ip').innerText = currentNodeOverrideCtx.ip || '-';
    document.getElementById('node-ovr-identity').innerText =
      `detected_label=${detected.label || '-'} role=${detected.role || '-'} zone=${detected.zone || '-'}`;
    const ovr = resolveNodeCorrection(node) || {};
    const scopeSel = document.getElementById('node-ovr-scope');
    if (scopeSel) {
      if (interfaceKeyFromNode(node)) scopeSel.value = 'interface';
      else if (isIpNodeId(node.id)) scopeSel.value = 'ip';
      else scopeSel.value = 'node';
    }
    const labelIn = document.getElementById('node-ovr-label');
    if (labelIn) labelIn.value = String(ovr.custom_label || '');
    const roleSel = document.getElementById('node-ovr-role');
    if (roleSel) roleSel.value = String(ovr.custom_role || '');
    const zoneIn = document.getElementById('node-ovr-zone');
    if (zoneIn) zoneIn.value = String(ovr.custom_zone || '');
    const notesIn = document.getElementById('node-ovr-notes');
    if (notesIn) notesIn.value = String(ovr.notes || '');
    const hiddenIn = document.getElementById('node-ovr-hidden');
    if (hiddenIn) hiddenIn.checked = !!ovr.hidden;
    modal.classList.remove('panel-hidden');
  }

  function closeNodeOverrideModal() {
    const modal = document.getElementById('node-override-modal');
    if (!modal) return;
    modal.classList.add('panel-hidden');
  }

  function onNodeOverrideBackdrop(ev) {
    if (ev.target && ev.target.id === 'node-override-modal') closeNodeOverrideModal();
  }

  async function saveNodeRoleOverride() {
    if (!currentNodeOverrideCtx?.id) return;
    const scope = document.getElementById('node-ovr-scope')?.value || 'node';
    const key = correctionKeyFromScope(currentNodeOverrideCtx, scope);
    if (!key) return;
    const roleVal = String(document.getElementById('node-ovr-role')?.value || '').trim();
    const payload = {
      key,
      entity_type: String(scope || 'node').toLowerCase(),
      custom_label: String(document.getElementById('node-ovr-label')?.value || '').trim(),
      custom_role: roleVal,
      custom_zone: String(document.getElementById('node-ovr-zone')?.value || '').trim(),
      notes: String(document.getElementById('node-ovr-notes')?.value || '').trim(),
      hidden: !!document.getElementById('node-ovr-hidden')?.checked,
    };
    await persistNodeCorrection(payload);
    closeNodeOverrideModal();
    renderDiagram();
  }

  async function clearNodeRoleOverride() {
    if (!currentNodeOverrideCtx?.id) return;
    const keys = [
      correctionKeyFromScope(currentNodeOverrideCtx, 'interface'),
      correctionKeyFromScope(currentNodeOverrideCtx, 'node'),
      correctionKeyFromScope(currentNodeOverrideCtx, 'destination'),
      correctionKeyFromScope(currentNodeOverrideCtx, 'ip'),
      correctionKeyFromScope(currentNodeOverrideCtx, 'subnet'),
    ].filter((v, i, arr) => !!v && arr.indexOf(v) === i);
    for (const k of keys) {
      await deleteNodeCorrection(k);
    }
    closeNodeOverrideModal();
    renderDiagram();
  }

  async function saveUISettingsFromModal() {
    uiSettings.fontScale = clampNum(document.getElementById('ui-font-size')?.value, 85, 130, 100);
    uiSettings.panelAlpha = clampNum(document.getElementById('ui-panel-opacity')?.value, 55, 100, 95);
    uiSettings.compact = !!document.getElementById('ui-compact-toggle')?.checked;
    applyUISettings(true);
    persistUISettings();
    const okThreatIntel = await saveThreatIntelConfig();
    const okAppSettings = await saveAppSettings();
    closeSettingsModal();
    document.getElementById('status').innerText = (okThreatIntel && okAppSettings) ? 'APP SETTINGS UPDATED' : 'PARTIAL SETTINGS UPDATE';
    setTimeout(() => map.resize(), 30);
  }

  function resetUISettings() {
    uiSettings = { fontScale: 100, panelAlpha: 95, compact: false };
    applyUISettings(true);
    refreshThreatIntelConfig();
    refreshAppSettings();
  }

  function normalizeCidrsInput(raw) {
    return String(raw || '')
      .replace(/\n/g, ',')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function normalizeGatewayHintsInput(raw) {
    return String(raw || '')
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((line) => {
        const parts = line.includes('=') ? line.split('=') : line.split(',');
        return { cidr: String(parts[0] || '').trim(), gateway: String(parts[1] || '').trim() };
      })
      .filter((x) => x.cidr && x.gateway);
  }

  function normalizePortsInput(raw) {
    const ports = String(raw || '')
      .replace(/\n/g, ',')
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isFinite(n) && n >= 1 && n <= 65535);
    return [...new Set(ports)].slice(0, 20);
  }

  function renderThreatIntelResult(js, summaryId = 'intel-risk-summary-modal', detailId = 'intel-detail-modal') {
    const summaryEl = document.getElementById(summaryId);
    const detailEl = document.getElementById(detailId);
    if (!summaryEl || !detailEl) return;

    if (js && js.error === 'local_ip_skipped') {
      summaryEl.innerHTML = `<span class="risk-badge risk-low">local</span> <span class="muted">Threat Intel skipped for local IP</span>`;
      detailEl.innerText = JSON.stringify(js, null, 2);
      return;
    }

    if (!js || !js.ok) {
      const err = js?.error || 'lookup_failed';
      const rec = js?.recommendation || 'no_external_signal';
      const errText = Array.isArray(js?.errors) && js.errors.length ? js.errors.join(', ') : err;
      summaryEl.innerHTML = `<span class="risk-badge risk-medium">unknown</span> <span class="muted">${errText}</span> <span class="muted">rec=${rec}</span>`;
      detailEl.innerText = JSON.stringify(js || {}, null, 2);
      return;
    }

    const level = String(js.best_risk_level || 'unknown').toLowerCase();
    const cls = level === 'high' ? 'risk-high' : (level === 'medium' ? 'risk-medium' : 'risk-low');
    summaryEl.innerHTML = `<span class="risk-badge ${cls}">${level}</span> score=${js.best_risk_score ?? 0} ip=${js.ip ?? '-'} source=${js.source ?? '-'} rec=${js.recommendation ?? '-'}`;

    const compact = {
      ip: js.ip,
      cached: js.cached,
      providers: (js.providers || []).map((p) => ({
        provider: p.provider,
        risk_level: p.risk_level,
        risk_score: p.risk_score,
        summary: p.summary,
        open_ports: p.open_ports,
        vulns: p.vulns,
        hostnames: p.hostnames
      })),
      errors: js.errors || []
    };
    detailEl.innerText = JSON.stringify(compact, null, 2);
  }

  function renderHostProfileResult(js, summaryId = 'host-profile-summary-modal') {
    const summaryEl = document.getElementById(summaryId);
    if (!summaryEl) return;
    if (!js || !js.ok) {
      summaryEl.innerHTML = `<span class="risk-badge risk-medium">profile</span> ${js?.error || 'profile_failed'}`;
      return;
    }
    const from = js.source === 'cache' ? 'cache' : 'live';
    summaryEl.innerHTML = `<span class="risk-badge risk-low">${js.node_type || 'unknown'}</span> ports=${(js.open_ports || []).join(',') || '-'} time=${js.scan_elapsed_ms ?? '-'}ms src=${from}`;
  }

  async function refreshThreatIntelConfig() {
    try {
      const res = await fetch('/api/threat-intel/config');
      const js = await res.json();
      if (!js || typeof js !== 'object') return;
      threatIntelConfig = { ...threatIntelConfig, ...js };
      document.getElementById('ti-enabled').checked = !!threatIntelConfig.enabled;
      document.getElementById('ti-provider-shodan').checked = !!threatIntelConfig.provider_shodan;
      document.getElementById('ti-provider-abuseipdb').checked = !!threatIntelConfig.provider_abuseipdb;
      document.getElementById('ti-provider-otx').checked = !!threatIntelConfig.provider_otx;
      document.getElementById('ti-cache-ttl').value = String(threatIntelConfig.cache_ttl_sec ?? 3600);
      document.getElementById('ti-timeout').value = String(threatIntelConfig.http_timeout_sec ?? 3);
      document.getElementById('ti-abuse-key-status').innerText = threatIntelConfig.has_abuseipdb_key ? 'key: set' : 'key: not set';
      document.getElementById('ti-otx-key-status').innerText = threatIntelConfig.has_otx_key ? 'key: set' : 'key: not set';
    } catch {}
  }

  async function saveThreatIntelConfig() {
    const abuseKeyInput = String(document.getElementById('ti-abuse-key')?.value || '').trim();
    const otxKeyInput = String(document.getElementById('ti-otx-key')?.value || '').trim();
    const body = {
      enabled: !!document.getElementById('ti-enabled')?.checked,
      provider_shodan: !!document.getElementById('ti-provider-shodan')?.checked,
      provider_abuseipdb: !!document.getElementById('ti-provider-abuseipdb')?.checked,
      provider_otx: !!document.getElementById('ti-provider-otx')?.checked,
      cache_ttl_sec: Number(document.getElementById('ti-cache-ttl')?.value || 3600),
      http_timeout_sec: Number(document.getElementById('ti-timeout')?.value || 3),
    };
    if (abuseKeyInput) body.abuseipdb_api_key = abuseKeyInput;
    if (otxKeyInput) body.otx_api_key = otxKeyInput;
    try {
      const res = await fetch('/api/threat-intel/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const js = await res.json();
      if (js && js.ok) {
        threatIntelConfig = { ...threatIntelConfig, ...(js.config || {}) };
        localStorage.setItem(THREAT_INTEL_PREFS_KEY, JSON.stringify({ last_ip: document.getElementById('intel-ip-input')?.value || '' }));
        document.getElementById('ti-abuse-key').value = '';
        document.getElementById('ti-otx-key').value = '';
        refreshThreatIntelConfig();
        return true;
      }
    } catch {}
    return false;
  }

  async function refreshAppSettings() {
    try {
      const res = await fetch('/api/app-settings');
      const js = await res.json();
      const cidrs = Array.isArray(js?.local_cidrs) ? js.local_cidrs : [];
      const hints = Array.isArray(js?.gateway_hints) ? js.gateway_hints : [];
      const hp = (js?.host_profiler && typeof js.host_profiler === 'object') ? js.host_profiler : {};
      nodeRoleOverrides = (js?.node_role_overrides && typeof js.node_role_overrides === 'object') ? js.node_role_overrides : {};
      appSettingsConfig = {
        local_cidrs: cidrs,
        gateway_hints: hints,
        host_profiler: {
          ...appSettingsConfig.host_profiler,
          ...hp,
          ports: Array.isArray(hp?.ports) ? hp.ports : (appSettingsConfig.host_profiler?.ports || []),
        },
        wan_path: {
          ...appSettingsConfig.wan_path,
          ...(js?.wan_path && typeof js.wan_path === 'object' ? js.wan_path : {}),
        },
      };
      const box = document.getElementById('app-local-cidrs');
      if (box) box.value = cidrs.join('\n');
      const hintBox = document.getElementById('app-gateway-hints');
      if (hintBox) hintBox.value = hints.map((h) => `${h.cidr}=${h.gateway}`).join('\n');
      const hpEnabled = document.getElementById('hp-enabled');
      const hpAllowLocal = document.getElementById('hp-allow-local');
      const hpAllowExternal = document.getElementById('hp-allow-external');
      const hpPorts = document.getElementById('hp-ports');
      const hpTimeout = document.getElementById('hp-timeout');
      const hpTtl = document.getElementById('hp-ttl');
      if (hpEnabled) hpEnabled.checked = !!appSettingsConfig.host_profiler.enabled;
      if (hpAllowLocal) hpAllowLocal.checked = !!appSettingsConfig.host_profiler.allow_local;
      if (hpAllowExternal) hpAllowExternal.checked = !!appSettingsConfig.host_profiler.allow_external;
      if (hpPorts) hpPorts.value = (appSettingsConfig.host_profiler.ports || []).join(',');
      if (hpTimeout) hpTimeout.value = String(appSettingsConfig.host_profiler.connect_timeout_ms ?? 120);
      if (hpTtl) hpTtl.value = String(appSettingsConfig.host_profiler.cache_ttl_sec ?? 1800);
      const wanEnabled = document.getElementById('wan-enabled');
      const wanIp = document.getElementById('wan-ip');
      const wanGwIp = document.getElementById('wan-gw-ip');
      const wanLabel = document.getElementById('wan-label');
      const wanGwLabel = document.getElementById('wan-gw-label');
      const wanTraceEnabled = document.getElementById('wan-trace-enabled');
      const wanTraceTtl = document.getElementById('wan-trace-ttl');
      const wanTraceHops = document.getElementById('wan-trace-hops');
      const wanTraceTimeout = document.getElementById('wan-trace-timeout');
      if (wanEnabled) wanEnabled.checked = !!appSettingsConfig.wan_path.enabled;
      if (wanIp) wanIp.value = String(appSettingsConfig.wan_path.wan_ip || '');
      if (wanGwIp) wanGwIp.value = String(appSettingsConfig.wan_path.wan_gateway_ip || '');
      if (wanLabel) wanLabel.value = String(appSettingsConfig.wan_path.wan_label || 'WAN');
      if (wanGwLabel) wanGwLabel.value = String(appSettingsConfig.wan_path.wan_gateway_label || 'WAN Gateway');
      if (wanTraceEnabled) wanTraceEnabled.checked = !!appSettingsConfig.wan_path.trace_enabled;
      if (wanTraceTtl) wanTraceTtl.value = String(appSettingsConfig.wan_path.trace_cache_ttl_sec ?? 1800);
      if (wanTraceHops) wanTraceHops.value = String(appSettingsConfig.wan_path.trace_max_hops ?? 6);
      if (wanTraceTimeout) wanTraceTimeout.value = String(appSettingsConfig.wan_path.trace_timeout_sec ?? 1);
    } catch {}
  }

  async function saveAppSettings() {
    const cidrs = normalizeCidrsInput(document.getElementById('app-local-cidrs')?.value || '');
    const gatewayHints = normalizeGatewayHintsInput(document.getElementById('app-gateway-hints')?.value || '');
    const hpPorts = normalizePortsInput(document.getElementById('hp-ports')?.value || '');
    const hostProfiler = {
      enabled: !!document.getElementById('hp-enabled')?.checked,
      allow_local: !!document.getElementById('hp-allow-local')?.checked,
      allow_external: !!document.getElementById('hp-allow-external')?.checked,
      connect_timeout_ms: Number(document.getElementById('hp-timeout')?.value || 120),
      cache_ttl_sec: Number(document.getElementById('hp-ttl')?.value || 1800),
      ports: hpPorts,
    };
    const wanPath = {
      enabled: !!document.getElementById('wan-enabled')?.checked,
      wan_ip: String(document.getElementById('wan-ip')?.value || '').trim(),
      wan_gateway_ip: String(document.getElementById('wan-gw-ip')?.value || '').trim(),
      wan_label: String(document.getElementById('wan-label')?.value || 'WAN').trim(),
      wan_gateway_label: String(document.getElementById('wan-gw-label')?.value || 'WAN Gateway').trim(),
      trace_enabled: !!document.getElementById('wan-trace-enabled')?.checked,
      trace_cache_ttl_sec: Number(document.getElementById('wan-trace-ttl')?.value || 1800),
      trace_max_hops: Number(document.getElementById('wan-trace-hops')?.value || 6),
      trace_timeout_sec: Number(document.getElementById('wan-trace-timeout')?.value || 1),
    };
    const safeOverrides = {};
    Object.entries(nodeRoleOverrides || {}).forEach(([ip, role]) => {
      const k = String(ip || '').trim();
      const r = String(role || '').trim();
      if (k && ['source', 'gateway', 'service', 'wan'].includes(r)) safeOverrides[k] = r;
    });
    try {
      const res = await fetch('/api/app-settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          local_cidrs: cidrs,
          gateway_hints: gatewayHints,
          host_profiler: hostProfiler,
          wan_path: wanPath,
          node_role_overrides: safeOverrides
        })
      });
      const js = await res.json();
      if (js?.ok && js?.settings && typeof js.settings === 'object') {
        appSettingsConfig = {
          ...appSettingsConfig,
          ...js.settings,
          host_profiler: {
            ...appSettingsConfig.host_profiler,
            ...(js.settings.host_profiler || {})
          }
        };
      }
      return !!js?.ok;
    } catch {
      return false;
    }
  }

  async function lookupThreatIntel(ip, forceRefresh = false, summaryId = 'intel-risk-summary-modal', detailId = 'intel-detail-modal') {
    const safeIp = String(ip || '').trim();
    if (!safeIp) return;
    try {
      const res = await fetch(`/api/threat-intel/ip?ip=${encodeURIComponent(safeIp)}&refresh=${forceRefresh ? '1' : '0'}`);
      const js = await res.json();
      renderThreatIntelResult(js, summaryId, detailId);
      if (js && js.ok) document.getElementById('status').innerText = `THREAT INTEL ${String(js.best_risk_level || 'unknown').toUpperCase()}`;
      return js;
    } catch {
      renderThreatIntelResult({ ok: false, error: 'request_failed', ip: safeIp }, summaryId, detailId);
      return null;
    }
  }

  async function lookupThreatIntelFromModal(forceRefresh = false) {
    const ip = document.getElementById('intel-ip-input')?.value || '';
    return lookupThreatIntel(ip, forceRefresh);
  }

  async function lookupHostProfile(ip, forceRefresh = false, summaryId = 'host-profile-summary-modal') {
    const safeIp = String(ip || '').trim();
    if (!safeIp) return null;
    try {
      const res = await fetch(`/api/host-profile/ip?ip=${encodeURIComponent(safeIp)}&refresh=${forceRefresh ? '1' : '0'}`);
      const js = await res.json();
      renderHostProfileResult(js, summaryId);
      if (js?.ok) document.getElementById('status').innerText = `HOST PROFILE ${String(js.node_type || 'unknown').toUpperCase()}`;
      return js;
    } catch {
      renderHostProfileResult({ ok: false, error: 'request_failed', ip: safeIp }, summaryId);
      return null;
    }
  }

  async function lookupHostProfileFromModal(forceRefresh = false) {
    const ip = document.getElementById('intel-ip-input')?.value || '';
    return lookupHostProfile(ip, forceRefresh);
  }

  // para evitar que live siga metiendo cosas en REPLAY
  // MAP
  // -----------------------
  const map = new Datamap({
    element: document.getElementById('container'),
    projection: 'mercator',
    responsive: true,
    fills: { defaultFill: '#080808', highlight: '#ffff00' },
    geographyConfig: {
      borderColor: '#002200',
      highlightOnHover: true,
      highlightFillColor: '#001500',
      popupOnHover: false
    },
    arcConfig: {
      strokeWidth: 1.5,
      arcSharpness: 0.6,
      popupOnHover: true,
      popupTemplate: function(geo, data) {
        const p = data.protocol || 'Otro';
        const c = protoColors[p] || '#fff';

        const sp = data.src_port ?? '-';
        const dp = data.dst_port ?? '-';

        const bytes = data.in_bytes ?? '-';
        const pkts = data.in_pkts ?? '-';
        const dur = data.duration_ms ?? '-';
        const t = data.unix_secs ? new Date(data.unix_secs * 1000).toLocaleString() : '-';

        return `<div style="font-size:0.8em;">
          <div style="color:${c}; font-weight:bold; margin-bottom:6px;">${p} FLOW</div>
          <div><span style="color:#666;">FROM</span> ${data.origin_ip}:${sp} <span style="color:#666;">[${data.country}]</span></div>
          <div><span style="color:#666;">TO</span> ${data.target_ip}:${dp} <span style="color:#666;">[${data.dst_country ?? '??'}]</span></div>
          <div style="margin-top:6px; color:#777;">
            bytes=${bytes} pkts=${pkts} durMs=${dur}
          </div>
          <div style="color:#777;">time=${t}</div>
        </div>`;
      }
    },
    bubblesConfig: {
      popupOnHover: true,
      animate: false,
      highlightOnHover: false,
      borderWidth: 2,
      fillOpacity: 0.8,
      popupTemplate: function(geo, data) {
        const p = data.protocol || 'Otro';
        const c = protoColors[p] || '#fff';
        const t = data.unix_secs ? new Date(data.unix_secs * 1000).toLocaleString() : '-';
        return `<div style="font-size:0.8em;">
          <div style="color:${c}; font-weight:bold; margin-bottom:6px;">${p} LOCAL FLOW</div>
          <div><span style="color:#666;">NODE</span> ${data.origin_ip}:${data.src_port ?? '-'}</div>
          <div><span style="color:#666;">TO</span> ${data.target_ip}:${data.dst_port ?? '-'}</div>
          <div style="margin-top:6px; color:#777;">bytes=${data.in_bytes ?? '-'} pkts=${data.in_pkts ?? '-'} durMs=${data.duration_ms ?? '-'}</div>
          <div style="color:#777;">time=${t}</div>
        </div>`;
      }
    },
    done: function(datamap) {
      datamap.svg.call(d3.behavior.zoom().scaleExtent([1, 20]).on("zoom", redraw));
      function redraw() {
        datamap.svg.selectAll("g").attr("transform", "translate(" + d3.event.translate + ")scale(" + d3.event.scale + ")");
      }
    }
  });

  window.addEventListener('resize', () => {
    if (currentViewMode === 'MAP') map.resize();
    else renderDiagram();
  });

  function isPrivateIp(ip) {
    const s = String(ip || '').trim();
    if (!s) return false;
    if (s.startsWith('10.')) return true;
    if (s.startsWith('192.168.')) return true;
    if (s.startsWith('127.')) return true;
    const m172 = /^172\.(\d{1,3})\./.exec(s);
    if (m172) {
      const n = Number(m172[1]);
      if (n >= 16 && n <= 31) return true;
    }
    return false;
  }

  function isValidIpv4(ip) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(String(ip || '').trim());
  }

  function ip4ToInt(ip) {
    const parts = String(ip || '').trim().split('.').map((x) => Number(x));
    if (parts.length !== 4 || parts.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
    return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
  }

  function ipInCidr4(ip, cidr) {
    if (!isValidIpv4(ip)) return false;
    const [netRaw, prefixRaw] = String(cidr || '').split('/');
    const prefix = Number(prefixRaw);
    if (!isValidIpv4(netRaw) || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const ipNum = ip4ToInt(ip);
    const netNum = ip4ToInt(netRaw);
    if (ipNum === null || netNum === null) return false;
    const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
    return (ipNum & mask) === (netNum & mask);
  }

  function isLocalBySettings(ip) {
    const s = String(ip || '').trim();
    if (!s) return false;
    const localCidrs = Array.isArray(appSettingsConfig?.local_cidrs) ? appSettingsConfig.local_cidrs : [];
    let hasValid = false;
    for (const cidr of localCidrs) {
      const c = String(cidr || '').trim();
      if (!c) continue;
      hasValid = true;
      if (ipInCidr4(s, c)) return true;
    }
    // Golden rule: if local CIDRs are configured, only those are LAN.
    if (hasValid) return false;
    return isPrivateIp(s);
  }

  function localCidrOfIp(ip) {
    const s = String(ip || '').trim();
    if (!s) return '';
    const localCidrs = Array.isArray(appSettingsConfig?.local_cidrs) ? appSettingsConfig.local_cidrs : [];
    for (const cidr of localCidrs) {
      const c = String(cidr || '').trim();
      if (c && ipInCidr4(s, c)) return c;
    }
    return '';
  }

  function inferGatewayFromHints(data) {
    const hints = Array.isArray(appSettingsConfig?.gateway_hints) ? appSettingsConfig.gateway_hints : [];
    const candidates = [String(data?.src_ip || '').trim(), String(data?.dst_ip || '').trim()].filter(Boolean);
    for (const ip of candidates) {
      if (!isLocalBySettings(ip)) continue;
      for (const hint of hints) {
        const cidr = String(hint?.cidr || '').trim();
        const gateway = String(hint?.gateway || '').trim();
        if (!cidr || !gateway) continue;
        if (ipInCidr4(ip, cidr)) return gateway;
      }
    }
    return '';
  }

  function bumpRoleScore(ip, gwDelta = 0, wgwDelta = 0) {
    const key = String(ip || '').trim();
    if (!key) return;
    const cur = pathInferenceState.scores.get(key) || { gw: 0, wgw: 0, seen: 0, lastTs: 0 };
    cur.gw += Number(gwDelta || 0);
    cur.wgw += Number(wgwDelta || 0);
    cur.seen += 1;
    cur.lastTs = Date.now() / 1000;
    pathInferenceState.scores.set(key, cur);
    if (pathInferenceState.scores.size > pathInferenceState.maxEntries) {
      const oldest = pathInferenceState.scores.keys().next().value;
      if (oldest) pathInferenceState.scores.delete(oldest);
    }
  }

  function updateEndpointGatewayHeuristic(ip, peerIp) {
    const nodeIp = String(ip || '').trim();
    const peer = String(peerIp || '').trim();
    if (!nodeIp || !isLocalBySettings(nodeIp)) return;

    const ownCidr = localCidrOfIp(nodeIp) || 'LOCAL';
    let stat = pathInferenceState.endpointStats.get(nodeIp);
    if (!stat) {
      stat = { ownCidr, peerCidrs: new Set(), seen: 0, lastTs: Date.now() / 1000 };
    }
    stat.seen += 1;
    stat.lastTs = Date.now() / 1000;

    const peerLocal = isLocalBySettings(peer);
    const peerCidr = peerLocal ? (localCidrOfIp(peer) || 'LOCAL') : 'EXT';
    if (peerCidr && peerCidr !== ownCidr) stat.peerCidrs.add(peerCidr);

    pathInferenceState.endpointStats.set(nodeIp, stat);
    if (pathInferenceState.endpointStats.size > pathInferenceState.maxEntries) {
      const oldest = pathInferenceState.endpointStats.keys().next().value;
      if (oldest) pathInferenceState.endpointStats.delete(oldest);
    }

    // Router-like behavior: one IP talking across multiple local CIDRs and/or external.
    const nPeers = stat.peerCidrs.size;
    const hasExt = stat.peerCidrs.has('EXT');
    if (nPeers >= 2) bumpRoleScore(nodeIp, 1.8, 0.2);
    if (hasExt && nPeers >= 2) bumpRoleScore(nodeIp, 1.0, 0.2);
    if (/\.1$/.test(nodeIp) && nPeers >= 1) bumpRoleScore(nodeIp, 0.6, 0);
  }

  function updateEndpointBehavior(data) {
    const src = String(data?.src_ip || '').trim();
    const dst = String(data?.dst_ip || '').trim();
    const exporter = String(data?.exporter_ip || '').trim();
    const nextHop = String(data?.next_hop_ip || '').trim();
    const dport = Number(data?.dst_port || 0);
    const webPorts = new Set([80, 443, 8080, 8443]);

    const touch = (ip, kind) => {
      if (!ip) return;
      const cur = pathInferenceState.endpointBehavior.get(ip) || {
        srcHits: 0,
        dstHits: 0,
        webDstHits: 0,
        exporterHits: 0,
        nextHopHits: 0,
        lastTs: 0,
      };
      cur.lastTs = Date.now() / 1000;
      if (kind === 'src') cur.srcHits += 1;
      if (kind === 'dst') cur.dstHits += 1;
      if (kind === 'webdst') cur.webDstHits += 1;
      if (kind === 'exporter') cur.exporterHits += 1;
      if (kind === 'nexthop') cur.nextHopHits += 1;
      pathInferenceState.endpointBehavior.set(ip, cur);
      if (pathInferenceState.endpointBehavior.size > pathInferenceState.maxEntries) {
        const oldest = pathInferenceState.endpointBehavior.keys().next().value;
        if (oldest) pathInferenceState.endpointBehavior.delete(oldest);
      }
    };

    touch(src, 'src');
    touch(dst, 'dst');
    if (isLocalBySettings(dst) && webPorts.has(dport)) touch(dst, 'webdst');
    if (exporter) touch(exporter, 'exporter');
    if (nextHop && nextHop !== '0.0.0.0' && nextHop !== '::') touch(nextHop, 'nexthop');
  }

  function applyNodeRoleOverride(ip, inferredRole) {
    const key = String(ip || '').trim();
    const forced = String(nodeRoleOverrides[key] || 'AUTO');
    if (!forced || forced === 'AUTO') return inferredRole;
    return forced;
  }

  function inferEndpointRole(ip, fallbackRole = 'source') {
    const s = String(ip || '').trim();
    if (!s) return fallbackRole;
    const forced = applyNodeRoleOverride(s, fallbackRole);
    if (forced !== fallbackRole) return forced;
    const gwScore = roleScore(s, 'gw');
    const wgwScore = roleScore(s, 'wgw');
    const stat = pathInferenceState.endpointStats.get(s);
    const behavior = pathInferenceState.endpointBehavior.get(s) || {};
    const peerSpread = stat ? stat.peerCidrs.size : 0;
    const exporterBoost = Number(behavior.exporterHits || 0) * 0.35;
    const hopBoost = Number(behavior.nextHopHits || 0) * 0.25;
    const webPenalty = Number(behavior.webDstHits || 0) * 0.5;
    const dstBiasPenalty = (Number(behavior.dstHits || 0) > (Number(behavior.srcHits || 0) * 2.4)) ? 1.2 : 0;
    const effectiveGw = gwScore + exporterBoost + hopBoost - webPenalty - dstBiasPenalty;
    const promoteToGw = effectiveGw >= (4.0 + Math.max(0, peerSpread - 1) * 0.3) && effectiveGw >= (wgwScore + 1.1);
    return promoteToGw ? 'gateway' : fallbackRole;
  }

  function gatewayConfidence(ip) {
    const s = String(ip || '').trim();
    if (!s) return 0;
    const gw = roleScore(s, 'gw');
    const wgw = roleScore(s, 'wgw');
    const spread = pathInferenceState.endpointStats.get(s)?.peerCidrs?.size || 0;
    const raw = (gw - wgw) + (spread * 0.25);
    const pct = Math.round(Math.max(0, Math.min(100, 50 + (raw * 10))));
    return pct;
  }

  function nodeIpFromId(nodeId, label = '') {
    const id = String(nodeId || '');
    if (id.startsWith('ip:')) return id.slice(3);
    if (id.startsWith('src:')) return id.slice(4);
    if (id.startsWith('gw:')) return id.slice(3);
    if (id.startsWith('wan:')) return id.slice(4);
    if (id.startsWith('wan-gw:')) return id.slice(7);
    if (id.startsWith('wan-hop:')) return id.slice(8);
    const m = /\b((?:\d{1,3}\.){3}\d{1,3})\b/.exec(String(label || ''));
    return m ? m[1] : '';
  }

  function roleScore(ip, role) {
    const cur = pathInferenceState.scores.get(String(ip || '').trim());
    if (!cur) return 0;
    const own = role === 'gw' ? Number(cur.gw || 0) : Number(cur.wgw || 0);
    const other = role === 'gw' ? Number(cur.wgw || 0) : Number(cur.gw || 0);
    const lastTs = Number(cur.lastTs || 0);
    const ageSec = lastTs > 0 ? Math.max(0, (Date.now() / 1000) - lastTs) : 0;
    const decay = 1 / (1 + (ageSec / 300)); // soft decay to reduce stale promotions.
    return (own - (other * 0.25)) * decay;
  }

  function inferPathRoles(data, srcZone, dstZone) {
    const exporter = String(data?.exporter_ip || '').trim();
    const nextHop = String(data?.next_hop_ip || '').trim();
    const hintGw = inferGatewayFromHints(data);
    const cfgWanGw = String(appSettingsConfig?.wan_path?.wan_gateway_ip || '').trim();
    const srcIp = String(data?.src_ip || '').trim();
    const dstIp = String(data?.dst_ip || '').trim();
    const forcedGwCandidates = [srcIp, dstIp, exporter, nextHop, hintGw].filter(Boolean)
      .filter((ip) => String(nodeRoleOverrides[String(ip || '').trim()] || '') === 'gateway');
    const forcedWanGwCandidates = [srcIp, dstIp, exporter, nextHop, cfgWanGw].filter(Boolean)
      .filter((ip) => String(nodeRoleOverrides[String(ip || '').trim()] || '') === 'wan');

    updateEndpointBehavior(data);
    updateEndpointGatewayHeuristic(srcIp, dstIp);
    updateEndpointGatewayHeuristic(dstIp, srcIp);

    if (exporter) {
      bumpRoleScore(exporter, 4, 0);
      bumpRoleScore(exporter, isLocalBySettings(exporter) ? 1 : 0, isLocalBySettings(exporter) ? 0 : 1);
    }
    if (nextHop && nextHop !== '0.0.0.0' && nextHop !== '::') {
      bumpRoleScore(nextHop, isLocalBySettings(nextHop) ? 1 : 0, isLocalBySettings(nextHop) ? 0.5 : 4);
    }
    if (hintGw) bumpRoleScore(hintGw, 3, 0);
    if (cfgWanGw) bumpRoleScore(cfgWanGw, 0, 3);

    const gwCandidates = [exporter, hintGw, nextHop].filter(Boolean);
    let gwIp = '';
    let gwBest = -1e9;
    for (const ip of gwCandidates) {
      let s = roleScore(ip, 'gw');
      if (ip === exporter) s += 3;
      if (isLocalBySettings(ip)) s += 1.2;
      if (ip === hintGw) s += 1.5;
      if (s > gwBest) {
        gwBest = s;
        gwIp = ip;
      }
    }

    const wgwCandidates = [cfgWanGw, nextHop, exporter].filter(Boolean);
    let wanGwIp = '';
    let wgwBest = -1e9;
    for (const ip of wgwCandidates) {
      if (gwIp && ip === gwIp) continue;
      let s = roleScore(ip, 'wgw');
      if (ip === nextHop) s += 2.5;
      if (!isLocalBySettings(ip)) s += 1.3;
      if (ip === cfgWanGw) s += 1.5;
      if (s > wgwBest) {
        wgwBest = s;
        wanGwIp = ip;
      }
    }

    if (forcedGwCandidates.length) gwIp = forcedGwCandidates[0];
    const forcedGwSet = new Set(forcedGwCandidates);
    if (!forcedGwSet.has(gwIp) && (gwIp === srcIp || gwIp === dstIp)) {
      const altGw = gwCandidates.find((ip) => ip && ip !== srcIp && ip !== dstIp);
      if (altGw) gwIp = altGw;
    }
    if (!gwIp) gwIp = exporter || hintGw || 'edge';
    const internetFlow = (srcZone !== 'LAN' || dstZone !== 'LAN');
    if (forcedWanGwCandidates.length) wanGwIp = forcedWanGwCandidates[0];
    const forcedWanSet = new Set(forcedWanGwCandidates);
    if (!forcedWanSet.has(wanGwIp) && (wanGwIp === srcIp || wanGwIp === dstIp || wanGwIp === gwIp)) {
      const altWanGw = wgwCandidates.find((ip) => ip && ip !== srcIp && ip !== dstIp && ip !== gwIp);
      if (altWanGw) wanGwIp = altWanGw;
    }
    if (!internetFlow) wanGwIp = '';
    return { gwIp, wanGwIp };
  }

  function resolveWanPathForFlow(data, srcZone, dstZone, inferred) {
    const cfg = (appSettingsConfig && appSettingsConfig.wan_path && typeof appSettingsConfig.wan_path === 'object')
      ? appSettingsConfig.wan_path
      : {};
    const enabled = cfg.enabled !== false;
    const internetFlow = (srcZone !== 'LAN' || dstZone !== 'LAN');
    if (!enabled || !internetFlow) return null;

    const wanIp = String(cfg.wan_ip || '').trim();
    const wanGwIp = String(cfg.wan_gateway_ip || inferred?.wanGwIp || data?.next_hop_ip || '').trim();
    if (!wanIp && !wanGwIp) return null;

    return {
      wanIp,
      wanGwIp,
      wanLabel: String(cfg.wan_label || 'WAN'),
      wanGwLabel: String(cfg.wan_gateway_label || 'WAN Gateway'),
    };
  }

  function serviceFromPort(port, proto) {
    const p = Number(port || 0);
    const pr = String(proto || '').toUpperCase();
    if (p === 53) return { key: 'dns', icon: 'DNS', label: 'DNS' };
    if (p === 80 || p === 443 || p === 8080 || p === 8443) return { key: 'web', icon: 'WEB', label: 'Web' };
    if ([25, 465, 587, 110, 143, 993, 995].includes(p)) return { key: 'mail', icon: 'MAIL', label: 'Mail' };
    if ([3306, 5432, 1433, 27017, 6379].includes(p)) return { key: 'db', icon: 'DB', label: 'Database' };
    if ([22, 3389, 5900].includes(p)) return { key: 'remote', icon: 'SSH', label: 'Remote' };
    if (pr === 'ICMP') return { key: 'icmp', icon: 'PING', label: 'ICMP' };
    return { key: 'unknown', icon: 'APP', label: p > 0 ? `Port ${p}` : 'Unknown' };
  }

  function applyNodeCorrectionVisual(node) {
    const ovr = resolveNodeCorrection(node);
    if (!ovr || typeof ovr !== 'object') {
      node.hidden = false;
      return node;
    }
    const det = (node.meta && node.meta.detected && typeof node.meta.detected === 'object')
      ? node.meta.detected
      : { label: node.label, role: node.role, zone: node.zone };
    const customLabel = String(ovr.custom_label || '').trim();
    const customRole = String(ovr.custom_role || '').trim();
    const customZone = String(ovr.custom_zone || '').trim();

    // Layered correction: raw detected identity remains in meta.detected.
    node.label = customLabel || String(det.label || node.label || node.id);
    node.role = customRole || String(det.role || node.role || 'source');
    node.zone = customZone || String(det.zone || node.zone || 'Unknown');
    node.hidden = !!ovr.hidden;
    node.meta = {
      ...(node.meta || {}),
      correction: {
        key: String(ovr.key || ''),
        notes: String(ovr.notes || ''),
        entity_type: String(ovr.entity_type || ''),
      }
    };
    if (node.role === 'gateway') node.icon = 'GW';
    else if (node.role === 'ingress') node.icon = 'IF-IN';
    else if (node.role === 'egress') node.icon = 'IF-OUT';
    return node;
  }

  function ensureDiagramNode(nodeId, cfg) {
    const now = Date.now() / 1000;
    const cur = diagramState.nodes.get(nodeId);
    if (cur) {
      const ip = nodeIpFromId(nodeId, cfg.label || cur.label || '');
      const resolvedRole = applyNodeRoleOverride(ip, cfg.role || cur.role || 'source');
      const rolePriority = { service: 0, source: 1, wan: 2, gateway: 3 };
      const curPr = Number(rolePriority[String(cur.role || '')] ?? 0);
      const nextPr = Number(rolePriority[String(resolvedRole || '')] ?? 0);
      // Keep stronger role evidence to avoid role flapping for the same IP node.
      cur.role = nextPr >= curPr ? resolvedRole : cur.role;
      if (resolvedRole === 'gateway') {
        cur.icon = 'GW';
        cur.zone = 'Edge';
      } else if (resolvedRole === 'wan') {
        cur.zone = 'WAN';
      } else if (resolvedRole === 'source') {
        cur.zone = 'LAN';
      } else if (resolvedRole === 'service') {
        cur.zone = (cfg.zone && cfg.zone !== 'LAN') ? cfg.zone : 'Internet';
      } else if (resolvedRole === 'ingress' || resolvedRole === 'egress') {
        cur.zone = 'Interface';
      }
      cur.meta = {
        ...(cur.meta || {}),
        ...(cfg.meta || {}),
        detected: {
          label: String(cfg.label || cur.meta?.detected?.label || cur.label || nodeId),
          role: String(cfg.role || cur.meta?.detected?.role || cur.role || 'source'),
          zone: String(cfg.zone || cur.meta?.detected?.zone || cur.zone || 'Unknown'),
        }
      };
      cur.lastTs = now;
      cur.hits = (cur.hits || 0) + 1;
      cur.bytes = Number(cur.bytes || 0) + Number(cfg.bytes || 0);
      return applyNodeCorrectionVisual(cur);
    }
    const node = {
      id: nodeId,
      role: cfg.role,
      label: cfg.label,
      icon: cfg.icon,
      proto: cfg.proto || 'Otro',
      zone: cfg.zone || 'Unknown',
      meta: {
        ...(cfg.meta || {}),
        detected: {
          label: String(cfg.label || nodeId),
          role: String(cfg.role || 'source'),
          zone: String(cfg.zone || 'Unknown'),
        }
      },
      bytes: Number(cfg.bytes || 0),
      hits: 1,
      lastTs: now,
      hidden: false,
    };
    diagramState.nodes.set(nodeId, node);
    return applyNodeCorrectionVisual(node);
  }

  function laneX(role, w) {
    if (role === 'source') return w * 0.12;
    if (role === 'gateway' || role === 'ingress') return w * 0.37;
    if (role === 'wan' || role === 'egress') return w * 0.62;
    return w * 0.86;
  }

  function ensureDiagramEdge(a, b, data) {
    const key = `${a}->${b}|${normalizeProto(data.protocol)}`;
    const now = Date.now() / 1000;
    const cur = diagramState.edges.get(key);
    if (cur) {
      cur.lastTs = now;
      cur.count += 1;
      cur.bytes += Number(data.in_bytes || 0);
      cur.pkts += Number(data.in_pkts || 0);
      return cur;
    }
    const edge = {
      key,
      from: a,
      to: b,
      proto: normalizeProto(data.protocol),
      count: 1,
      bytes: Number(data.in_bytes || 0),
      pkts: Number(data.in_pkts || 0),
      lastTs: now,
      sample: {
        src_ip: data.src_ip,
        dst_ip: data.dst_ip,
        src_port: data.src_port,
        dst_port: data.dst_port,
        exporter_ip: data.exporter_ip,
        next_hop_ip: data.next_hop_ip,
        input_snmp: data.input_snmp,
        output_snmp: data.output_snmp,
        input_if_name: data.input_if_name,
        output_if_name: data.output_if_name,
        trace_hops: Array.isArray(data.trace_hops) ? data.trace_hops.slice(0, 6) : [],
      }
    };
    diagramState.edges.set(key, edge);
    return edge;
  }

  function pruneDiagram() {
    const now = Date.now() / 1000;
    for (const [k, e] of diagramState.edges.entries()) {
      if ((now - e.lastTs) > diagramState.staleSec) diagramState.edges.delete(k);
    }
    const activeNodeIds = new Set();
    for (const e of diagramState.edges.values()) {
      activeNodeIds.add(e.from);
      activeNodeIds.add(e.to);
    }
    for (const [k, n] of diagramState.nodes.entries()) {
      if ((now - n.lastTs) > diagramState.staleSec && !activeNodeIds.has(k)) diagramState.nodes.delete(k);
    }

    if (diagramState.nodes.size > diagramState.maxNodes) {
      const sorted = [...diagramState.nodes.values()].sort((a, b) => (a.lastTs - b.lastTs));
      const removeN = sorted.slice(0, Math.max(0, diagramState.nodes.size - diagramState.maxNodes));
      removeN.forEach((n) => diagramState.nodes.delete(n.id));
    }
    if (diagramState.edges.size > diagramState.maxEdges) {
      const sorted = [...diagramState.edges.values()].sort((a, b) => (a.lastTs - b.lastTs));
      const removeE = sorted.slice(0, Math.max(0, diagramState.edges.size - diagramState.maxEdges));
      removeE.forEach((e) => diagramState.edges.delete(e.key));
    }
  }

  function initDiagramLayers() {
    if (diagramState.svg) return;
    diagramState.svg = d3.select('#diagram-svg');
    diagramState.svg.selectAll('*').remove();
    diagramState.viewport = diagramState.svg.append('g').attr('class', 'diagram-viewport');
    diagramState.layerLanes = diagramState.viewport.append('g').attr('class', 'lanes');
    diagramState.layerEdges = diagramState.viewport.append('g').attr('class', 'edges');
    diagramState.layerNodes = diagramState.viewport.append('g').attr('class', 'nodes');
    diagramState.layerLegend = diagramState.svg.append('g').attr('class', 'legend');

    diagramState.zoom = d3.behavior.zoom().scaleExtent([0.6, 4]).on('zoom', function() {
      if (!diagramState.viewport) return;
      const tr = d3.event.translate || [0, 0];
      const sc = d3.event.scale || 1;
      diagramState.viewport.attr('transform', `translate(${tr[0]},${tr[1]})scale(${sc})`);
    });
    diagramState.svg.call(diagramState.zoom);
  }

  function getNodePos(nodeId) {
    return diagramState.nodePos.get(nodeId) || null;
  }

  function showDiagramTooltip(html, ev) {
    const tip = document.getElementById('diagram-tooltip');
    if (!tip) return;
    tip.innerHTML = html;
    tip.style.display = 'block';
    const x = ev?.clientX ?? 0;
    const y = ev?.clientY ?? 0;
    tip.style.left = `${x + 12}px`;
    tip.style.top = `${y + 12}px`;
  }

  function hideDiagramTooltip() {
    const tip = document.getElementById('diagram-tooltip');
    if (!tip) return;
    tip.style.display = 'none';
  }

  function renderDiagram() {
    initDiagramLayers();
    const svgEl = document.getElementById('diagram-svg');
    if (!svgEl) return;
    const rect = svgEl.getBoundingClientRect();
    const w = Math.max(600, rect.width || 0);
    const h = Math.max(360, rect.height || 0);

    for (const n of diagramState.nodes.values()) {
      applyNodeCorrectionVisual(n);
    }

    const ifaceMode = topologyIsInterfaceBased();
    const laneGroups = ifaceMode
      ? { source: [], ingress: [], egress: [], service: [] }
      : { source: [], gateway: [], wan: [], service: [] };
    const laneForNode = (n) => {
      if (ifaceMode && n.role === 'ingress') return 'ingress';
      if (ifaceMode && n.role === 'egress') return 'egress';
      if (n.role === 'gateway') return 'gateway';
      if (n.role === 'wan') return 'wan';
      const z = String(n.zone || '').toLowerCase();
      if (z === 'external' || z === 'internet') return 'service';
      if (z === 'lan') return 'source';
      return (n.role === 'service') ? 'service' : 'source';
    };
    for (const n of diagramState.nodes.values()) {
      laneGroups[laneForNode(n)]?.push(n);
    }
    for (const lane of Object.keys(laneGroups)) {
      laneGroups[lane].sort((a, b) => {
        if (ifaceMode && lane === 'source') {
          const ak = String(a.meta?.ingressKey || '');
          const bk = String(b.meta?.ingressKey || '');
          if (ak !== bk) return ak.localeCompare(bk);
        }
        return (b.bytes - a.bytes) || (b.hits - a.hits);
      });
      const arr = laneGroups[lane];
      arr.forEach((n, i) => {
        const y = (h * (i + 1)) / (arr.length + 1);
        diagramState.nodePos.set(n.id, { x: laneX(lane, w), y });
      });
    }

    const nodes = [...diagramState.nodes.values()].filter((n) => getNodePos(n.id) && !n.hidden);
    const visibleNodeIds = new Set(nodes.map((n) => n.id));
    const edges = [...diagramState.edges.values()].filter((e) => getNodePos(e.from) && getNodePos(e.to) && visibleNodeIds.has(e.from) && visibleNodeIds.has(e.to));

    const laneDefs = ifaceMode
      ? [
          { role: 'source', name: 'SOURCE HOSTS', x0: 0, x1: w * 0.25, color: 'rgba(60,140,80,0.10)' },
          { role: 'ingress', name: 'INGRESS IF', x0: w * 0.25, x1: w * 0.5, color: 'rgba(250,200,80,0.08)' },
          { role: 'egress', name: 'EGRESS IF', x0: w * 0.5, x1: w * 0.75, color: 'rgba(255,160,90,0.08)' },
          { role: 'service', name: 'DESTINATION', x0: w * 0.75, x1: w, color: 'rgba(80,160,220,0.08)' },
        ]
      : [
          { role: 'source', name: 'LAN', x0: 0, x1: w * 0.25, color: 'rgba(60,140,80,0.10)' },
          { role: 'gateway', name: 'GATEWAY', x0: w * 0.25, x1: w * 0.5, color: 'rgba(250,200,80,0.08)' },
          { role: 'wan', name: 'WAN', x0: w * 0.5, x1: w * 0.75, color: 'rgba(255,160,90,0.08)' },
          { role: 'service', name: 'INTERNET / SERVICES', x0: w * 0.75, x1: w, color: 'rgba(80,160,220,0.08)' },
        ];
    const laneSel = diagramState.layerLanes.selectAll('g.lane').data(laneDefs, (d) => d.role);
    laneSel.exit().remove();
    const laneEnter = laneSel.enter().append('g').attr('class', 'lane');
    laneEnter.append('rect');
    laneEnter.append('text').attr('class', 'lane-label').style('font-size', '11px').style('font-weight', 'bold');
    laneSel.select('rect')
      .attr('x', (d) => d.x0)
      .attr('y', 0)
      .attr('width', (d) => Math.max(2, d.x1 - d.x0))
      .attr('height', h)
      .style('fill', (d) => d.color)
      .style('stroke', 'rgba(0,255,65,.12)')
      .style('stroke-width', 1);
    laneSel.select('text.lane-label')
      .attr('x', (d) => d.x0 + 8)
      .attr('y', 16)
      .style('fill', '#9cffbf')
      .text((d) => d.name);

    const selE = diagramState.layerEdges.selectAll('line.edge').data(edges, (d) => d.key);
    selE.exit().remove();
    selE.enter().append('line').attr('class', 'edge')
      .style('stroke-opacity', 0.7)
      .style('pointer-events', 'stroke');
    selE
      .attr('x1', (d) => getNodePos(d.from).x)
      .attr('y1', (d) => getNodePos(d.from).y)
      .attr('x2', (d) => getNodePos(d.to).x)
      .attr('y2', (d) => getNodePos(d.to).y)
      .style('stroke', (d) => protoColors[d.proto] || '#ccc')
      .style('stroke-width', (d) => Math.max(1, Math.min(5, 1 + Math.log10(1 + (d.bytes || 0) / 5000))))
      .on('mousemove', function(d) {
        const nh = d.sample.next_hop_ip ? `<br>nextHop=${d.sample.next_hop_ip}` : '';
        const inName = d.sample.input_if_name ? ` (${d.sample.input_if_name})` : '';
        const outName = d.sample.output_if_name ? ` (${d.sample.output_if_name})` : '';
        const snmp = `<br>ifIn=${d.sample.input_snmp ?? '-'}${inName} ifOut=${d.sample.output_snmp ?? '-'}${outName}`;
        showDiagramTooltip(
          `<b>${d.proto}</b><br>${d.sample.src_ip}:${d.sample.src_port ?? '-'} -> ${d.sample.dst_ip}:${d.sample.dst_port ?? '-'}${nh}${snmp}<br>flows=${formatNum(d.count)} bytes=${formatNum(d.bytes)} pkts=${formatNum(d.pkts)}`,
          d3.event
        );
      })
      .on('mouseout', hideDiagramTooltip);

    const selN = diagramState.layerNodes.selectAll('g.node').data(nodes, (d) => d.id);
    selN.exit().remove();
    const enteredN = selN.enter().append('g').attr('class', 'node');
    enteredN.append('circle').attr('r', 12).style('stroke', '#003300').style('stroke-width', 1.2);
    enteredN.append('text').attr('class', 'icon').attr('text-anchor', 'middle').attr('dy', '0.35em').style('font-size', '8px').style('fill', '#001100').style('font-weight', 'bold');
    enteredN.append('text').attr('class', 'label').attr('x', 16).attr('dy', '0.35em').style('font-size', '10px').style('fill', '#9df');

    selN
      .attr('transform', (d) => {
        const p = getNodePos(d.id);
        return `translate(${p.x},${p.y})`;
      })
      .on('mousemove', function(d) {
        const ip = nodeIpFromId(d.id, d.label);
        const conf = d.role === 'gateway' ? gatewayConfidence(ip) : null;
        const confLine = (conf !== null) ? `<br>gw_confidence=${conf}%` : '';
        const ifMeta = (d.meta && (d.meta.ifIndex || d.meta.ifName))
          ? `<br>ifIndex=${d.meta.ifIndex ?? '-'} ifName=${d.meta.ifName || '-'}`
          : '';
        const notes = String(d.meta?.correction?.notes || '').trim();
        const notesLine = notes ? `<br>notes=${shortLabel(notes, 120)}` : '';
        const s = d.meta?.sample || {};
        const inNm = s.input_if_name ? ` (${s.input_if_name})` : '';
        const outNm = s.output_if_name ? ` (${s.output_if_name})` : '';
        const sampleLine = s.src_ip || s.dst_ip
          ? `<br>src=${s.src_ip || '-'} dst=${s.dst_ip || '-'}<br>ifIn=${s.input_snmp ?? '-'}${inNm} ifOut=${s.output_snmp ?? '-'}${outNm}<br>bytes=${formatNum(s.bytes || 0)} pkts=${formatNum(s.packets || 0)}`
          : '';
        showDiagramTooltip(
          `<b>${d.label}</b><br>role=${d.role} zone=${d.zone}${ifMeta}${confLine}${notesLine}${sampleLine}<br>hits=${formatNum(d.hits)} bytes=${formatNum(d.bytes)}`,
          d3.event
        );
      })
      .on('click', function(d) {
        openNodeOverrideModal(d);
        if (d3.event && d3.event.stopPropagation) d3.event.stopPropagation();
      })
      .on('contextmenu', function(d) {
        if (d3.event && d3.event.preventDefault) d3.event.preventDefault();
        openNodeOverrideModal(d);
        if (d3.event && d3.event.stopPropagation) d3.event.stopPropagation();
      })
      .on('mouseout', hideDiagramTooltip);
    selN.select('circle').style('fill', (d) => {
      if (d.role === 'ingress') return '#ffd166';
      if (d.role === 'egress') return '#ffad6e';
      if (d.role === 'gateway') return '#ffd166';
      if (d.role === 'wan') return '#ffad6e';
      if (d.role === 'service') return '#6ee7ff';
      return '#a4ff7a';
    });
    selN.select('text.icon').text((d) => shortLabel(d.icon || 'N', 4));
    selN.select('text.label').text((d) => {
      if (d.role !== 'gateway') return shortLabel(d.label || d.id, 28);
      const ip = nodeIpFromId(d.id, d.label);
      const c = gatewayConfidence(ip);
      return shortLabel(`${d.label || d.id} [${c}%]`, 30);
    });

    const legendItems = ifaceMode
      ? [
          { c: '#a4ff7a', t: 'Source Host' },
          { c: '#ffd166', t: 'Ingress Interface' },
          { c: '#ffad6e', t: 'Egress Interface' },
          { c: '#6ee7ff', t: 'Destination' },
        ]
      : [
          { c: '#a4ff7a', t: 'Source Host' },
          { c: '#ffd166', t: 'Gateway / Edge' },
          { c: '#ffad6e', t: 'WAN Transit' },
          { c: '#6ee7ff', t: 'Service Node' },
        ];
    const lSel = diagramState.layerLegend.selectAll('g.li').data(legendItems, (d) => d.t);
    lSel.exit().remove();
    const lEnter = lSel.enter().append('g').attr('class', 'li');
    lEnter.append('circle').attr('r', 4);
    lEnter.append('text').attr('x', 10).attr('dy', '0.35em').style('font-size', '10px').style('fill', '#8fc');
    lSel.attr('transform', (d, i) => `translate(${w - 170},${66 + i * 14})`);
    lSel.select('circle').style('fill', (d) => d.c);
    lSel.select('text').text((d) => d.t);
  }

  function emitDiagramPulse(fromId, toId, proto) {
    const p1 = getNodePos(fromId);
    const p2 = getNodePos(toId);
    if (!p1 || !p2 || !diagramState.viewport) return;
    const pulse = diagramState.viewport.append('circle')
      .attr('cx', p1.x).attr('cy', p1.y).attr('r', 3)
      .style('fill', protoColors[proto] || '#fff')
      .style('opacity', 0.9);
    gsap.to(pulse.node(), {
      attr: { cx: p2.x, cy: p2.y, r: 1.5 },
      duration: 0.45,
      ease: 'power1.out',
      onComplete: () => pulse.remove()
    });
  }

  function normalizeDiagramSubview(modeName) {
    const m = String(modeName || 'ALL').trim().toUpperCase();
    return (m === 'WAN' || m === 'LAN') ? m : 'ALL';
  }

  function updateDiagramSubviewHud() {
    const sel = document.getElementById('diagram-subview');
    if (sel) sel.value = normalizeDiagramSubview(currentDiagramSubview);
    const topoSel = document.getElementById('diagram-topology-mode');
    if (topoSel) topoSel.value = String(currentTopologyMode || 'INTERFACE');
    const statsEl = document.getElementById('diagram-subview-stats');
    if (statsEl) {
      const s = diagramSubviewStats || { shown: 0, total: 0, lan: 0, wan: 0 };
      statsEl.innerText = `shown=${formatNum(s.shown)} total=${formatNum(s.total)} lan=${formatNum(s.lan)} wan=${formatNum(s.wan)}`;
    }
  }

  function normalizeTopologyMode(modeName) {
    const m = String(modeName || 'INTERFACE').trim().toUpperCase();
    return m === 'IP' ? 'IP' : 'INTERFACE';
  }

  function topologyIsInterfaceBased() {
    return normalizeTopologyMode(currentTopologyMode) === 'INTERFACE';
  }

  async function refreshInterfaceNameCache() {
    try {
      const res = await fetch('/api/debug/netflow/interfaces');
      const js = await res.json();
      const names = (js && js.interface_names && typeof js.interface_names === 'object') ? js.interface_names : {};
      interfaceNameCache = names;
    } catch {}
  }

  function resolveIfName(exporterIp, ifIndex, fallback = '') {
    const idx = Number(ifIndex || 0);
    if (!Number.isFinite(idx) || idx <= 0) return fallback || '';
    const exp = String(exporterIp || '').trim();
    const byExp = (interfaceNameCache && interfaceNameCache[exp] && typeof interfaceNameCache[exp] === 'object')
      ? interfaceNameCache[exp]
      : {};
    const v = String(byExp[String(idx)] || fallback || '').trim();
    return v || '';
  }

  function ifaceLabel(exporterIp, ifIndex, explicitName = '') {
    const idx = Number(ifIndex || 0);
    if (!Number.isFinite(idx) || idx <= 0) return 'IF#?';
    const name = String(explicitName || resolveIfName(exporterIp, idx, '') || '').trim();
    return name ? `${name} (IF#${idx})` : `IF#${idx}`;
  }

  function subnet24OfIp(ip) {
    const s = String(ip || '').trim();
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(s);
    if (!m) return '';
    return `${m[1]}.${m[2]}.${m[3]}.0/24`;
  }

  function bumpCounterMap(m, key) {
    const k = String(key || '').trim();
    if (!k) return;
    m.set(k, Number(m.get(k) || 0) + 1);
  }

  function dominantCounterKey(m) {
    let bestK = '';
    let bestV = -1;
    for (const [k, v] of (m || new Map()).entries()) {
      const n = Number(v || 0);
      if (n > bestV) {
        bestV = n;
        bestK = k;
      }
    }
    return bestK;
  }

  function updateSubnetIfStats(data) {
    const sub = subnet24OfIp(data?.src_ip);
    if (!sub) return;
    let cur = subnetIfStats.get(sub);
    if (!cur) cur = { in: new Map(), out: new Map(), seen: 0 };
    cur.seen += 1;
    bumpCounterMap(cur.in, String(data?.input_snmp || ''));
    bumpCounterMap(cur.out, String(data?.output_snmp || ''));
    subnetIfStats.set(sub, cur);
    if (subnetIfStats.size > 64) {
      const oldest = subnetIfStats.keys().next().value;
      if (oldest) subnetIfStats.delete(oldest);
    }
  }

  function renderSubnetIfStatsPanel() {
    const el = document.getElementById('diagram-ifstats');
    if (!el) return;
    const preferred = Array.from(subnetIfStats.entries())
      .sort((a, b) => Number(b?.[1]?.seen || 0) - Number(a?.[1]?.seen || 0))
      .slice(0, 4)
      .map((it) => String(it?.[0] || ''));
    if (!preferred.length) {
      el.innerText = 'No subnet interface stats yet';
      return;
    }
    const lines = [];
    for (const sub of preferred) {
      const cur = subnetIfStats.get(sub);
      if (!cur) {
        lines.push(`${sub} -> in:- out:-`);
        continue;
      }
      const din = dominantCounterKey(cur.in);
      const dout = dominantCounterKey(cur.out);
      lines.push(`${sub} -> in:${din || '-'} out:${dout || '-'}`);
    }
    el.innerText = lines.join('\n');
  }

  function setTopologyMode(modeName, persist = true) {
    currentTopologyMode = normalizeTopologyMode(modeName);
    updateDiagramSubviewHud();
    if (persist) localStorage.setItem(TOPOLOGY_MODE_PREFS_KEY, currentTopologyMode);
    const hint = document.getElementById('diagram-lane-hint');
    if (hint) {
      hint.innerHTML = currentTopologyMode === 'IP'
        ? '<b>SOC Diagram</b> lanes: LAN -> GATEWAY -> WAN -> INTERNET'
        : '<b>SOC Diagram</b> lanes: SOURCE -> INGRESS IF -> EGRESS IF -> DESTINATION';
    }
    clearDiagram();
    if (currentViewMode === 'DIAGRAM') renderDiagram();
    const topoLabel = currentTopologyMode === 'IP' ? 'IP-BASED TOPOLOGY' : 'INTERFACE-BASED TOPOLOGY';
    document.getElementById('status').innerText = `FLOW DIAGRAM VIEW (${topoLabel})`;
  }

  function setTopologyModeFromUI() {
    setTopologyMode(document.getElementById('diagram-topology-mode')?.value || 'INTERFACE');
  }

  function resetDiagramSubviewStats() {
    diagramSubviewStats = { total: 0, shown: 0, lan: 0, wan: 0 };
    updateDiagramSubviewHud();
  }

  function classifyDiagramFlowType(srcZone, dstZone, wanPath) {
    const srcLan = String(srcZone || '').toUpperCase() === 'LAN';
    const dstLan = String(dstZone || '').toUpperCase() === 'LAN';
    if (srcLan && dstLan) return 'LAN';
    if (wanPath) return 'WAN';
    if (!srcLan || !dstLan) return 'WAN';
    return 'LAN';
  }

  function diagramSubviewAllows(flowType) {
    const sub = normalizeDiagramSubview(currentDiagramSubview);
    if (sub === 'ALL') return true;
    return sub === String(flowType || '').toUpperCase();
  }

  function setDiagramSubview(modeName, persist = true) {
    currentDiagramSubview = normalizeDiagramSubview(modeName);
    updateDiagramSubviewHud();
    if (persist) localStorage.setItem(DIAGRAM_SUBVIEW_PREFS_KEY, currentDiagramSubview);
    // Fase 1: filtro visual. Limpiar evita mezclar topologias previas de otra sub-vista.
    clearDiagram();
    if (currentViewMode === 'DIAGRAM') renderDiagram();
    const label = currentDiagramSubview === 'WAN' ? 'WAN TRAFFIC' : (currentDiagramSubview === 'LAN' ? 'LAN TRAFFIC' : 'ALL TRAFFIC');
    document.getElementById('status').innerText = `FLOW DIAGRAM VIEW (${label})`;
  }

  function setDiagramSubviewFromUI() {
    setDiagramSubview(document.getElementById('diagram-subview')?.value || 'ALL');
  }

  function addDiagramFlowIp(data, srcZone, dstZone) {
    const svc = serviceFromPort(data.dst_port, data.protocol);
    const srcId = `ip:${data.src_ip}`;
    const dstId = `ip:${data.dst_ip}`;
    const inferred = inferPathRoles(data, srcZone, dstZone);
    const gwName = String(inferred.gwIp || 'edge');
    const gwId = `ip:${gwName}`;
    const hasDistinctGateway = !!gwName && gwId !== srcId && gwId !== dstId;
    const wanPath = resolveWanPathForFlow(data, srcZone, dstZone, inferred);
    const srcRole = inferEndpointRole(data.src_ip, 'source');
    const dstRole = inferEndpointRole(data.dst_ip, 'service');
    const sampleMeta = {
      src_ip: data.src_ip,
      dst_ip: data.dst_ip,
      input_snmp: data.input_snmp,
      output_snmp: data.output_snmp,
      input_if_name: data.input_if_name,
      output_if_name: data.output_if_name,
      bytes: Number(data.in_bytes || 0),
      packets: Number(data.in_pkts || 0),
    };

    ensureDiagramNode(srcId, {
      role: srcRole,
      label: `${data.src_ip}`,
      icon: srcRole === 'gateway' ? 'GW' : (srcZone === 'LAN' ? 'HOST' : 'EXT'),
      zone: srcRole === 'gateway' ? 'Edge' : srcZone,
      meta: { sample: sampleMeta },
      proto: data.protocol,
      bytes: data.in_bytes
    });
    if (hasDistinctGateway) {
      ensureDiagramNode(gwId, {
        role: 'gateway',
        label: gwName,
        icon: 'GW',
        zone: 'Edge',
        meta: { sample: sampleMeta },
        proto: data.protocol,
        bytes: data.in_bytes
      });
    }
    ensureDiagramNode(dstId, {
      role: dstRole,
      label: `${svc.label} ${data.dst_ip}`,
      icon: dstRole === 'gateway' ? 'GW' : svc.icon,
      zone: dstRole === 'gateway' ? 'Edge' : dstZone,
      meta: { sample: sampleMeta },
      proto: data.protocol,
      bytes: data.in_bytes
    });

    let wanId = '';
    let wanGwId = '';
    let traceHopIds = [];
    if (wanPath) {
      wanId = wanPath.wanIp ? `wan:${wanPath.wanIp}` : 'wan:transit';
      if (wanPath.wanIp) wanId = `ip:${wanPath.wanIp}`;
      wanGwId = wanPath.wanGwIp ? `ip:${wanPath.wanGwIp}` : '';
      ensureDiagramNode(wanId, {
        role: 'wan',
        label: wanPath.wanIp ? `${wanPath.wanLabel} ${wanPath.wanIp}` : `${wanPath.wanLabel}`,
        icon: 'WAN',
        zone: 'WAN',
        proto: data.protocol,
        bytes: data.in_bytes
      });
      if (wanGwId) {
        ensureDiagramNode(wanGwId, {
          role: 'wan',
          label: `${wanPath.wanGwLabel} ${wanPath.wanGwIp}`,
          icon: 'WGW',
          zone: 'WAN',
          proto: data.protocol,
          bytes: data.in_bytes
        });
      }

      const hops = Array.isArray(data.trace_hops) ? data.trace_hops.slice(0, 8) : [];
      traceHopIds = hops
        .map((ip) => String(ip || '').trim())
        .filter(Boolean)
        .map((ip, idx) => {
          const hid = `ip:${ip}`;
          ensureDiagramNode(hid, {
            role: 'wan',
            label: `Hop ${idx + 1} ${ip}`,
            icon: 'HOP',
            zone: 'WAN',
            proto: data.protocol,
            bytes: data.in_bytes
          });
          return hid;
        });
    }

    const hasDistinctWanGw = !!wanGwId && wanGwId !== srcId && wanGwId !== dstId && wanGwId !== gwId;
    let chain = hasDistinctGateway ? [srcId, gwId, dstId] : [srcId, dstId];
    const outboundToInternet = srcZone === 'LAN' && dstZone !== 'LAN';
    const inboundFromInternet = srcZone !== 'LAN' && dstZone === 'LAN';
    if (wanPath) {
      if (outboundToInternet) {
        chain = hasDistinctGateway ? [srcId, gwId] : [srcId];
        if (wanId) chain.push(wanId);
        if (hasDistinctWanGw) chain.push(wanGwId);
        if (traceHopIds.length) chain.push(...traceHopIds);
        chain.push(dstId);
      } else if (inboundFromInternet) {
        chain = [srcId];
        if (traceHopIds.length) chain.push(...traceHopIds.slice().reverse());
        if (hasDistinctWanGw) chain.push(wanGwId);
        if (wanId) chain.push(wanId);
        if (hasDistinctGateway) chain.push(gwId);
        chain.push(dstId);
      }
    }
    chain = chain.filter((id, idx) => id && (idx === 0 || id !== chain[idx - 1]));

    const newEdges = [];
    for (let i = 0; i < chain.length - 1; i++) {
      newEdges.push(ensureDiagramEdge(chain[i], chain[i + 1], data));
    }
    return newEdges;
  }

  function addDiagramFlowInterface(data, srcZone, dstZone) {
    const srcId = `ip:${data.src_ip}`;
    const dstId = `ip:${data.dst_ip}`;
    const inIdx = Number(data.input_snmp || 0);
    const outIdx = Number(data.output_snmp || 0);
    data.input_if_name = String(data.input_if_name || resolveIfName(data.exporter_ip, inIdx, '') || '').trim();
    data.output_if_name = String(data.output_if_name || resolveIfName(data.exporter_ip, outIdx, '') || '').trim();
    const sampleMeta = {
      src_ip: data.src_ip,
      dst_ip: data.dst_ip,
      input_snmp: data.input_snmp,
      output_snmp: data.output_snmp,
      input_if_name: data.input_if_name,
      output_if_name: data.output_if_name,
      bytes: Number(data.in_bytes || 0),
      packets: Number(data.in_pkts || 0),
    };
    const ifInId = inIdx > 0 ? `ifin:${data.exporter_ip || 'exp'}:${inIdx}` : 'ifin:unknown';
    const ifOutId = outIdx > 0 ? `ifout:${data.exporter_ip || 'exp'}:${outIdx}` : 'ifout:unknown';
    const dstRole = dstZone === 'LAN' ? 'source' : 'service';

    ensureDiagramNode(srcId, {
      role: 'source',
      label: `${data.src_ip}`,
      icon: srcZone === 'LAN' ? 'HOST' : 'EXT',
      zone: srcZone,
      meta: { ingressKey: ifInId, sample: sampleMeta },
      proto: data.protocol,
      bytes: data.in_bytes
    });

    ensureDiagramNode(ifInId, {
      role: 'ingress',
      label: ifaceLabel(data.exporter_ip, inIdx, data.input_if_name),
      icon: 'IF-IN',
      zone: 'Interface',
      meta: { ifIndex: inIdx, ifName: data.input_if_name || '', sample: sampleMeta },
      proto: data.protocol,
      bytes: data.in_bytes
    });

    ensureDiagramNode(ifOutId, {
      role: 'egress',
      label: ifaceLabel(data.exporter_ip, outIdx, data.output_if_name),
      icon: 'IF-OUT',
      zone: 'Interface',
      meta: { ifIndex: outIdx, ifName: data.output_if_name || '', sample: sampleMeta },
      proto: data.protocol,
      bytes: data.in_bytes
    });

    ensureDiagramNode(dstId, {
      role: dstRole,
      label: `${data.dst_ip}`,
      icon: dstRole === 'service' ? 'SVC' : 'HOST',
      zone: dstZone,
      meta: { sample: sampleMeta },
      proto: data.protocol,
      bytes: data.in_bytes
    });

    const chain = [srcId, ifInId];
    if (ifOutId !== ifInId) chain.push(ifOutId);
    chain.push(dstId);

    const newEdges = [];
    for (let i = 0; i < chain.length - 1; i++) {
      newEdges.push(ensureDiagramEdge(chain[i], chain[i + 1], data));
    }
    return newEdges;
  }

  function addDiagramFlow(data) {
    if (!data) return;
    const srcZone = isLocalBySettings(data.src_ip) ? 'LAN' : 'External';
    const dstZone = isLocalBySettings(data.dst_ip) ? 'LAN' : 'Internet';
    const inferred = inferPathRoles(data, srcZone, dstZone);
    const wanPath = resolveWanPathForFlow(data, srcZone, dstZone, inferred);
    const flowType = classifyDiagramFlowType(srcZone, dstZone, wanPath);

    diagramSubviewStats.total += 1;
    if (flowType === 'LAN') diagramSubviewStats.lan += 1;
    else diagramSubviewStats.wan += 1;
    if (!diagramSubviewAllows(flowType)) {
      updateDiagramSubviewHud();
      return;
    }
    diagramSubviewStats.shown += 1;
    updateDiagramSubviewHud();

    updateSubnetIfStats(data);
    renderSubnetIfStatsPanel();

    const newEdges = topologyIsInterfaceBased()
      ? addDiagramFlowInterface(data, srcZone, dstZone)
      : addDiagramFlowIp(data, srcZone, dstZone);

    pruneDiagram();
    renderDiagram();
    newEdges.forEach((e) => emitDiagramPulse(e.from, e.to, e.proto));
  }

  function clearDiagram() {
    diagramState.nodes.clear();
    diagramState.edges.clear();
    diagramState.nodePos.clear();
    pathInferenceState.scores.clear();
    pathInferenceState.endpointStats.clear();
    pathInferenceState.endpointBehavior.clear();
    subnetIfStats.clear();
    renderSubnetIfStatsPanel();
    hideDiagramTooltip();
    if (diagramState.svg) {
      diagramState.svg.selectAll('*').remove();
      diagramState.viewport = diagramState.svg.append('g').attr('class', 'diagram-viewport');
      diagramState.layerLanes = diagramState.viewport.append('g').attr('class', 'lanes');
      diagramState.layerEdges = diagramState.viewport.append('g').attr('class', 'edges');
      diagramState.layerNodes = diagramState.viewport.append('g').attr('class', 'nodes');
      diagramState.layerLegend = diagramState.svg.append('g').attr('class', 'legend');
      if (diagramState.zoom) {
        diagramState.svg.call(diagramState.zoom);
        diagramState.zoom.translate([0, 0]).scale(1);
      }
    }
    resetDiagramSubviewStats();
  }

  // -----------------------
  // FILTERS + CONTROLS
  // -----------------------
  function setViewMode(modeName) {
    const next = String(modeName || 'MAP').toUpperCase() === 'DIAGRAM' ? 'DIAGRAM' : 'MAP';
    currentViewMode = next;
    const mapEl = document.getElementById('container');
    const diagramEl = document.getElementById('diagram-container');
    if (mapEl) mapEl.style.display = currentViewMode === 'MAP' ? 'block' : 'none';
    if (diagramEl) diagramEl.style.display = currentViewMode === 'DIAGRAM' ? 'block' : 'none';
    const sel = document.getElementById('view-mode');
    if (sel) sel.value = currentViewMode;
    localStorage.setItem(VIEW_MODE_PREFS_KEY, currentViewMode);
    if (currentViewMode === 'MAP') {
      map.resize();
      renderArcs();
    } else {
      renderDiagram();
    }
    document.getElementById('status').innerText = currentViewMode === 'MAP' ? 'MAP VIEW' : 'FLOW DIAGRAM VIEW';
  }

  function setViewModeFromUI() {
    setViewMode(document.getElementById('view-mode')?.value || 'MAP');
  }

  function renderFlowVisual(data) {
    if (currentViewMode === 'DIAGRAM') addDiagramFlow(data);
    else addArc(data);
  }

  function setFilter(proto) {
    currentFilter = proto;
    document.querySelectorAll('.filter-btn').forEach(btn => {
      btn.classList.toggle('active', btn.innerText === proto);
    });
    clearLog(true);

    // si estamos en replay, recarga buffer alrededor del playhead para aplicar filtros "clean"
    if (mode === 'REPLAY') {
      preloadAroundPlayhead(REPLAY_BACK_SEC, REPLAY_FORWARD_SEC);
    }
  }

  function togglePause() {
    // solo aplica a LIVE
    if (mode !== 'LIVE') return;

    isPaused = !isPaused;
    const btn = document.getElementById('pauseBtn');
    btn.innerText = isPaused ? "RESUME LIVE" : "PAUSE LIVE";
    btn.classList.toggle('paused', isPaused);
    document.getElementById('status').innerText = isPaused ? "LIVE PAUSED" : "LIVE FEED ACTIVE";

    if (isPaused) {
      pauseArcAnimations();
      pauseRippleAnimations();
    } else {
      resumeArcAnimations();
      resumeRippleAnimations();
    }
  }

  function clearLog(keepStatus=false) {
    clearAllArcAnimations();
    clearAllRippleAnimations();
    document.getElementById('log-container').innerHTML = '';
    document.getElementById('flow-count').innerText = '0';
    const flowCountDrawer = document.getElementById('flow-count-drawer');
    if (flowCountDrawer) flowCountDrawer.innerText = '0';
    activeArcs = [];
    activeRipples = [];
    pinnedArc = null;
    clearDiagram();
    if (currentViewMode === 'MAP') renderArcs();
    else renderDiagram();
    if (!keepStatus) document.getElementById('status').innerText = "CLEARED";
  }

  function toggleAutoPrune() {
    autoPrune = !autoPrune;
    const btns = [...document.querySelectorAll('#controls .btn-control')];
    const btn = btns.find(b => b.innerText.startsWith('AUTO PRUNE'));
    btn.innerText = autoPrune ? "AUTO PRUNE: ON" : "AUTO PRUNE: OFF";
  }

  function passesIpFilter(data) {
    const f = (document.getElementById('ip-filter').value || '').trim();
    if (!f) return true;
    const s = `${data.src_ip ?? ''} ${data.dst_ip ?? ''}`.toLowerCase();
    return s.includes(f.toLowerCase());
  }

  function normalizeProto(p) {
    return (p && protoColors[p]) ? p : (p || 'Otro');
  }

  function formatNum(n) {
    if (n === null || n === undefined) return '-';
    if (typeof n !== 'number') n = Number(n);
    if (Number.isNaN(n)) return '-';
    if (n >= 1e9) return (n/1e9).toFixed(2) + 'G';
    if (n >= 1e6) return (n/1e6).toFixed(2) + 'M';
    if (n >= 1e3) return (n/1e3).toFixed(2) + 'K';
    return String(n);
  }

  function shortLabel(s, maxLen=22) {
    const txt = String(s ?? '-');
    if (txt.length <= maxLen) return txt;
    return txt.slice(0, maxLen - 1) + '…';
  }

  async function refreshAlertRules() {
    try {
      const res = await fetch('/api/alerts/rules');
      const js = await res.json();
      document.getElementById('rule-window').value = String(js.window_sec ?? '');
      document.getElementById('rule-ports').value = String(js.scan_min_unique_ports ?? '');
      document.getElementById('rule-dsts').value = String(js.scan_min_unique_dsts ?? '');
      document.getElementById('rule-exfil').value = String(js.exfil_min_bytes ?? '');
      document.getElementById('rule-cooldown').value = String(js.cooldown_sec ?? '');
    } catch {}
  }

  async function saveAlertRules() {
    const body = {
      window_sec: Number(document.getElementById('rule-window').value || 60),
      scan_min_unique_ports: Number(document.getElementById('rule-ports').value || 20),
      scan_min_unique_dsts: Number(document.getElementById('rule-dsts').value || 15),
      exfil_min_bytes: Number(document.getElementById('rule-exfil').value || 50000000),
      cooldown_sec: Number(document.getElementById('rule-cooldown').value || 120)
    };

    try {
      const res = await fetch('/api/alerts/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const js = await res.json();
      if (js && js.ok) {
        document.getElementById('status').innerText = 'ALERT RULES UPDATED';
        refreshAlertRules();
      } else {
        document.getElementById('status').innerText = 'ALERT RULES UPDATE FAILED';
      }
    } catch {
      document.getElementById('status').innerText = 'ALERT RULES UPDATE FAILED';
    }
  }

  function openAlertSetupModal() {
    const modal = document.getElementById('alert-setup-modal');
    if (!modal) return;
    modal.classList.remove('panel-hidden');
    refreshAlertSetup();
  }

  function closeAlertSetupModal() {
    const modal = document.getElementById('alert-setup-modal');
    if (!modal) return;
    modal.classList.add('panel-hidden');
  }

  function onAlertSetupBackdrop(ev) {
    if (ev.target && ev.target.id === 'alert-setup-modal') closeAlertSetupModal();
  }

  async function refreshAlertSetup() {
    try {
      const res = await fetch('/api/alerts/setup');
      const js = await res.json();
      const q = js.quick || {};
      const scan = q.scan || {};
      const exfil = q.exfil || {};
      const cyber = q.cyber_threat || {};

      document.getElementById('qs-enabled').checked = !!scan.enabled;
      document.getElementById('qs-window').value = String(scan.window_sec ?? 60);
      document.getElementById('qs-ports').value = String(scan.min_unique_ports ?? 20);
      document.getElementById('qs-dsts').value = String(scan.min_unique_dsts ?? 15);

      document.getElementById('qe-enabled').checked = !!exfil.enabled;
      document.getElementById('qe-window').value = String(exfil.window_sec ?? 60);
      document.getElementById('qe-bytes').value = String(exfil.min_bytes ?? 50000000);

      document.getElementById('qc-enabled').checked = !!cyber.enabled;
      document.getElementById('qc-window').value = String(cyber.window_sec ?? 60);
      document.getElementById('qc-dsts').value = String(cyber.min_unique_dsts ?? 15);
      document.getElementById('qc-bytes').value = String(cyber.min_bytes ?? 10000000);
      document.getElementById('qc-require').checked = !!cyber.require_scan_and_exfil;

      document.getElementById('advanced-rules-json').value = JSON.stringify(js.advanced_rules || [], null, 2);
      refreshWebhookConfig();
      refreshRuleHealth();
    } catch {
      document.getElementById('status').innerText = 'ALERT SETUP LOAD FAILED';
    }
  }

  async function refreshWebhookConfig() {
    try {
      const res = await fetch('/api/integrations/webhook');
      const js = await res.json();
      document.getElementById('wh-enabled').checked = !!js.enabled;
      document.getElementById('wh-url').value = String(js.url ?? '');
      document.getElementById('wh-header').value = String(js.auth_header ?? 'X-Webhook-Token');
      document.getElementById('wh-timeout').value = String(js.timeout_sec ?? 3);
    } catch {}
  }

  async function saveWebhookConfig() {
    const body = {
      enabled: !!document.getElementById('wh-enabled').checked,
      url: String(document.getElementById('wh-url').value || '').trim(),
      auth_header: String(document.getElementById('wh-header').value || 'X-Webhook-Token').trim(),
      timeout_sec: Number(document.getElementById('wh-timeout').value || 3),
    };
    const token = String(document.getElementById('wh-token').value || '').trim();
    if (token) body.auth_token = token;
    try {
      const res = await fetch('/api/integrations/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const js = await res.json();
      if (js?.ok) {
        document.getElementById('wh-token').value = '';
        return true;
      }
    } catch {}
    return false;
  }

  async function testWebhook() {
    const okSave = await saveWebhookConfig();
    if (!okSave) {
      document.getElementById('status').innerText = 'WEBHOOK CONFIG SAVE FAILED';
      return;
    }
    try {
      const res = await fetch('/api/integrations/webhook/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload: { source: 'mylo', kind: 'manual_test' } })
      });
      const js = await res.json();
      document.getElementById('status').innerText = js?.ok ? 'WEBHOOK TEST OK' : `WEBHOOK TEST FAIL (${js?.error || 'error'})`;
    } catch {
      document.getElementById('status').innerText = 'WEBHOOK TEST FAIL';
    }
  }

  async function refreshRuleHealth() {
    try {
      const res = await fetch('/api/alerts/rule-stats?window_sec=3600&limit=8');
      const js = await res.json();
      if (!Array.isArray(js) || js.length === 0) {
        document.getElementById('rule-health').innerText = 'No alert matches in last hour';
        return;
      }
      const txt = js.map((r) => `${r.rule_key}: hits=${r.hits} srcs=${r.unique_src_ips}`).join(' | ');
      document.getElementById('rule-health').innerText = txt;
    } catch {
      document.getElementById('rule-health').innerText = 'Rule health unavailable';
    }
  }

  async function runBacktest() {
    const win = Number(document.getElementById('bt-window').value || 3600);
    const lim = Number(document.getElementById('bt-limit').value || 100000);
    const endUnix = Math.floor(Date.now() / 1000);
    const startUnix = Math.max(1, endUnix - Math.max(300, win));
    try {
      const res = await fetch('/api/alerts/backtest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          start_unix: startUnix,
          end_unix: endUnix,
          limit: lim,
          max_alerts: 5000
        })
      });
      const js = await res.json();
      if (!js?.ok) {
        document.getElementById('backtest-result').innerText = JSON.stringify(js || {}, null, 2);
        return;
      }
      const summary = {
        flows_evaluated: js.flows_evaluated,
        alerts_emitted: js.alerts_emitted,
        counts_by_rule: js.counts_by_rule,
        top_sources: js.top_sources?.slice(0, 5) || []
      };
      document.getElementById('backtest-result').innerText = JSON.stringify(summary, null, 2);
      document.getElementById('status').innerText = 'BACKTEST DONE';
    } catch {
      document.getElementById('backtest-result').innerText = 'Backtest failed';
      document.getElementById('status').innerText = 'BACKTEST FAILED';
    }
  }

  async function saveAlertSetup() {
    let advRules = [];
    try {
      advRules = JSON.parse(document.getElementById('advanced-rules-json').value || '[]');
      if (!Array.isArray(advRules)) throw new Error('advanced_rules must be array');
    } catch {
      document.getElementById('status').innerText = 'ADVANCED RULES JSON INVALID';
      return;
    }

    const body = {
      quick: {
        scan: {
          enabled: !!document.getElementById('qs-enabled').checked,
          window_sec: Number(document.getElementById('qs-window').value || 60),
          min_unique_ports: Number(document.getElementById('qs-ports').value || 20),
          min_unique_dsts: Number(document.getElementById('qs-dsts').value || 15),
          severity: 'medium'
        },
        exfil: {
          enabled: !!document.getElementById('qe-enabled').checked,
          window_sec: Number(document.getElementById('qe-window').value || 60),
          min_bytes: Number(document.getElementById('qe-bytes').value || 50000000),
          severity: 'high'
        },
        cyber_threat: {
          enabled: !!document.getElementById('qc-enabled').checked,
          window_sec: Number(document.getElementById('qc-window').value || 60),
          min_unique_dsts: Number(document.getElementById('qc-dsts').value || 15),
          min_bytes: Number(document.getElementById('qc-bytes').value || 10000000),
          require_scan_and_exfil: !!document.getElementById('qc-require').checked,
          severity: 'high'
        }
      },
      advanced_rules: advRules
    };

    try {
      const okWebhook = await saveWebhookConfig();
      const res = await fetch('/api/alerts/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const js = await res.json();
      if (js && js.ok) {
        document.getElementById('status').innerText = okWebhook ? 'ALERT SETUP UPDATED' : 'SETUP UPDATED (WEBHOOK SAVE FAILED)';
        refreshAlertSetup();
      } else {
        document.getElementById('status').innerText = 'ALERT SETUP UPDATE FAILED';
      }
    } catch {
      document.getElementById('status').innerText = 'ALERT SETUP UPDATE FAILED';
    }
  }

  function applyRuleSnippet(mode = 'append') {
    const key = String(document.getElementById('rule-snippet-select')?.value || '').trim();
    const snippet = ALERT_RULE_SNIPPETS[key];
    if (!snippet) {
      document.getElementById('status').innerText = 'SNIPPET NOT FOUND';
      return;
    }

    let current = [];
    try {
      current = JSON.parse(document.getElementById('advanced-rules-json').value || '[]');
      if (!Array.isArray(current)) current = [];
    } catch {
      current = [];
    }

    let out = [];
    if (mode === 'replace') {
      out = [snippet];
    } else {
      out = current.slice();
      const hasId = out.some((r) => String(r?.id || '') === String(snippet.id || ''));
      if (hasId) {
        const ts = Math.floor(Date.now() / 1000);
        const cloned = JSON.parse(JSON.stringify(snippet));
        cloned.id = `${snippet.id}_${ts}`;
        cloned.name = `${snippet.name} ${ts}`;
        out.push(cloned);
      } else {
        out.push(snippet);
      }
    }

    document.getElementById('advanced-rules-json').value = JSON.stringify(out, null, 2);
    document.getElementById('status').innerText = mode === 'replace' ? 'SNIPPET REPLACED' : 'SNIPPET APPENDED';
  }

  function renderAlert(alert) {
    const container = document.getElementById('alerts-container');
    if (!container) return;
    if (container.innerText === 'No alerts yet') container.innerHTML = '';

    const el = document.createElement('div');
    el.className = `alert-item ${alert.severity === 'high' ? 'high' : ''}`;
    const dt = alert.ts ? new Date(alert.ts * 1000).toLocaleTimeString() : '-';
    const src = alert.src_ip ?? '?';
    const detail = alert.type === 'scan_suspected'
      ? `ports=${alert.unique_ports ?? '?'} dsts=${alert.unique_dsts ?? '?'}`
      : `bytes=${formatNum(alert.bytes_window ?? 0)}`;
    const intelBtn = src && src !== '?' ? `<button class="btn-control" style="padding:2px 6px;margin-left:8px;" data-intel-ip="${src}">Intel</button>` : '';
    el.innerHTML = `<b>${alert.type}</b> <span class=\"muted\">${dt}</span>${intelBtn}<br><span class=\"muted\">${src} ${detail}</span>`;

    const btn = el.querySelector('[data-intel-ip]');
    if (btn) {
      btn.onclick = (ev) => {
        ev.stopPropagation();
        const ip = btn.getAttribute('data-intel-ip') || '';
        if (!ip) return;
        openIntelModal(ip);
        lookupThreatIntel(ip, false);
      };
    }

    container.prepend(el);
    while (container.childNodes.length > 12) {
      container.removeChild(container.lastChild);
    }
  }

  function makeArc(data, strokeColorOverride=null, strokeWidthOverride=null) {
    const p = normalizeProto(data.protocol);
    return {
      origin: { latitude: data.src_lat, longitude: data.src_lon },
      destination: { latitude: data.dst_lat, longitude: data.dst_lon },
      protocol: p,
      origin_ip: data.src_ip,
      target_ip: data.dst_ip,
      country: data.src_country,
      dst_country: data.dst_country,
      src_port: data.src_port,
      dst_port: data.dst_port,
      in_bytes: data.in_bytes,
      in_pkts: data.in_pkts,
      duration_ms: data.duration_ms,
      unix_secs: data.unix_secs,
      options: {
        strokeColor: strokeColorOverride || (protoColors[p] || '#fff'),
        strokeWidth: strokeWidthOverride || 1.5
      }
    };
  }

  function renderArcs() {
    if (pinnedArc) map.arc([...activeArcs, pinnedArc]);
    else map.arc(activeArcs);
    map.bubbles(activeRipples);
  }

  function queueRenderArcs() {
    if (arcRenderQueued) return;
    arcRenderQueued = true;
    requestAnimationFrame(() => {
      arcRenderQueued = false;
      renderArcs();
    });
  }

  function makeRipple(data) {
    const proto = normalizeProto(data.protocol);
    return {
      latitude: data.src_lat,
      longitude: data.src_lon,
      radius: 2,
      fillKey: 'highlight',
      fillOpacity: 0.95,
      borderColor: protoColors[proto] || '#ffffff',
      borderWidth: 2,
      borderOpacity: 0.95,
      protocol: proto,
      origin_ip: data.src_ip,
      target_ip: data.dst_ip,
      src_port: data.src_port,
      dst_port: data.dst_port,
      in_bytes: data.in_bytes,
      in_pkts: data.in_pkts,
      duration_ms: data.duration_ms,
      unix_secs: data.unix_secs,
      country: data.src_country,
      dst_country: data.dst_country
    };
  }

  function isSamePointFlow(data) {
    const slat = Number(data.src_lat);
    const slon = Number(data.src_lon);
    const dlat = Number(data.dst_lat);
    const dlon = Number(data.dst_lon);
    if (![slat, slon, dlat, dlon].every(Number.isFinite)) return false;
    return Math.abs(slat - dlat) < 0.0001 && Math.abs(slon - dlon) < 0.0001;
  }

  function clearArcAnimation(arc) {
    const tween = arcAnimations.get(arc);
    if (!tween) return;
    tween.kill();
    arcAnimations.delete(arc);
  }

  function removeArc(arc, shouldRender = true) {
    clearArcAnimation(arc);
    activeArcs = activeArcs.filter(a => a !== arc);
    if (shouldRender) renderArcs();
  }

  function scheduleArcAnimation(arc, ttlMs) {
    if (!arc || typeof arc !== 'object') return;
    if (!arc.options || typeof arc.options !== 'object') arc.options = {};
    const durationSec = Math.max(0.05, (Number(ttlMs) || 1) / 1000);
    const state = { progress: 0 };
    const baseOpacity = Number(arc.options.strokeOpacity ?? 1);

    const tween = gsap.to(state, {
      progress: 1,
      duration: durationSec,
      ease: "none",
      onUpdate: () => {
        if (!arc.options || !activeArcs.includes(arc)) {
          clearArcAnimation(arc);
          return;
        }
        arc.options.strokeOpacity = Math.max(0.05, (Number.isFinite(baseOpacity) ? baseOpacity : 1) * (1 - state.progress));
        queueRenderArcs();
      },
      onComplete: () => {
        arcAnimations.delete(arc);
        activeArcs = activeArcs.filter(a => a !== arc);
        renderArcs();
      }
    });

    arcAnimations.set(arc, tween);
  }

  function pauseArcAnimations() {
    arcAnimations.forEach((tween) => tween.pause());
  }

  function resumeArcAnimations() {
    arcAnimations.forEach((tween) => tween.resume());
  }

  function clearAllArcAnimations() {
    arcAnimations.forEach((tween) => tween.kill());
    arcAnimations.clear();
  }

  function clearRippleAnimation(ripple) {
    const tween = rippleAnimations.get(ripple);
    if (!tween) return;
    tween.kill();
    rippleAnimations.delete(ripple);
  }

  function removeRipple(ripple, shouldRender = true) {
    clearRippleAnimation(ripple);
    activeRipples = activeRipples.filter(r => r !== ripple);
    if (shouldRender) renderArcs();
  }

  function scheduleRippleAnimation(ripple, ttlMs) {
    const durationSec = Math.max(0.05, (Number(ttlMs) || 1) / 1000);
    const state = { progress: 0 };
    const maxRadius = 28;

    const tween = gsap.to(state, {
      progress: 1,
      duration: durationSec,
      ease: "none",
      onUpdate: () => {
        if (!activeRipples.includes(ripple)) {
          clearRippleAnimation(ripple);
          return;
        }
        ripple.radius = 2 + (maxRadius * state.progress);
        ripple.fillOpacity = Math.max(0.02, 0.95 * (1 - state.progress));
        ripple.borderOpacity = Math.max(0.02, 0.95 * (1 - state.progress));
        queueRenderArcs();
      },
      onComplete: () => {
        rippleAnimations.delete(ripple);
        activeRipples = activeRipples.filter(r => r !== ripple);
        renderArcs();
      }
    });

    rippleAnimations.set(ripple, tween);
  }

  function pauseRippleAnimations() {
    rippleAnimations.forEach((tween) => tween.pause());
  }

  function resumeRippleAnimations() {
    rippleAnimations.forEach((tween) => tween.resume());
  }

  function clearAllRippleAnimations() {
    rippleAnimations.forEach((tween) => tween.kill());
    rippleAnimations.clear();
  }

  function updateFlowCount() {
    const c = document.getElementById('log-container').childNodes.length;
    document.getElementById('flow-count').innerText = String(c);
    const flowCountDrawer = document.getElementById('flow-count-drawer');
    if (flowCountDrawer) flowCountDrawer.innerText = String(c);
  }

  function insertLogEntry(data) {
    const proto = normalizeProto(data.protocol);
    const color = protoColors[proto] || '#fff';

    const sp = data.src_port ?? '-';
    const dp = data.dst_port ?? '-';

    const bytes = data.in_bytes ?? null;
    const pkts  = data.in_pkts ?? null;

    const logContainer = document.getElementById('log-container');
    const entry = document.createElement('div');
    entry.className = 'log-entry';
    entry.style.borderLeft = `4px solid ${color}`;

    const exporter = data.exporter_ip ? ` via ${data.exporter_ip}` : '';
    const t = data.unix_secs ? new Date(data.unix_secs * 1000).toLocaleTimeString() : '';

    entry.innerHTML = `
      <span class="protocol-tag" style="background:${color}">${proto}</span>
      <div class="small muted">${t} [${data.src_country ?? '??'}] ${data.src_ip}:${sp} âž” [${data.dst_country ?? '??'}] ${data.dst_ip}:${dp}${exporter}</div>
      <div class="small" style="margin-top:6px;">
        <span class="muted">bytes=</span>${formatNum(bytes)}
        <span class="muted" style="margin-left:10px;">pkts=</span>${formatNum(pkts)}
        <span class="muted" style="margin-left:10px;">durMs=</span>${formatNum(data.duration_ms)}
      </div>
    `;

    entry.onmouseenter = () => {
      if (pinnedArc) return;
      const h = makeArc(data, '#ffffff', 3);
      map.arc([...activeArcs, h]);
      map.bubbles(activeRipples);
    };
    entry.onmouseleave = () => renderArcs();

    entry.onclick = () => {
      if (pinnedArc) {
        pinnedArc = null;
        document.getElementById('status').innerText = "PIN CLEARED";
        renderArcs();
        return;
      }
      pinnedArc = makeArc(data, '#ffffff', 3);
      document.getElementById('status').innerText = "PINNED FLOW";
      renderArcs();
    };

    logContainer.prepend(entry);

    if (autoPrune) {
      while (logContainer.childNodes.length > MAX_LOG) {
        logContainer.removeChild(logContainer.lastChild);
      }
    }
    updateFlowCount();
  }

  function addArc(data) {
    const slat = Number(data?.src_lat);
    const slon = Number(data?.src_lon);
    const dlat = Number(data?.dst_lat);
    const dlon = Number(data?.dst_lon);
    if (![slat, slon, dlat, dlon].every(Number.isFinite)) return;

    if (isSamePointFlow(data)) {
      const ripple = makeRipple(data);
      activeRipples.push(ripple);
      if (activeRipples.length > MAX_RIPPLES) {
        const removed = activeRipples.shift();
        if (removed) removeRipple(removed, false);
      }
      renderArcs();
      scheduleRippleAnimation(ripple, parseInt(document.getElementById('arc-timeout').value, 10));
      return;
    }

    const arc = makeArc(data);
    if (!arc || typeof arc !== 'object') return;
    if (!arc.options || typeof arc.options !== 'object') arc.options = {};
    arc.options.strokeOpacity = 1;
    activeArcs.push(arc);
    if (activeArcs.length > MAX_ARCS) {
      const removedArc = activeArcs.shift();
      if (removedArc) removeArc(removedArc, false);
    }
    renderArcs();
    scheduleArcAnimation(arc, parseInt(document.getElementById('arc-timeout').value, 10));
  }

  // -----------------------
  // INIT
  // -----------------------
  setSpeedFromUI();
  setReplayTimingFromUI();
  updateModeUI();
  restorePanelPrefs();
  restoreLogDrawerState();
  restoreLogTab();
  updateFocusModeUI();
  loadNodeRoleOverrides();
  setViewMode(localStorage.getItem(VIEW_MODE_PREFS_KEY) || 'MAP');
  setTopologyMode(localStorage.getItem(TOPOLOGY_MODE_PREFS_KEY) || 'INTERFACE', false);
  setDiagramSubview(localStorage.getItem(DIAGRAM_SUBVIEW_PREFS_KEY) || 'ALL', false);
  loadUISettings();
  const uiFontInput = document.getElementById('ui-font-size');
  const uiAlphaInput = document.getElementById('ui-panel-opacity');
  const uiCompactInput = document.getElementById('ui-compact-toggle');
  if (uiFontInput) uiFontInput.addEventListener('input', () => {
    uiSettings.fontScale = clampNum(uiFontInput.value, 85, 130, 100);
    applyUISettings(true);
  });
  if (uiAlphaInput) uiAlphaInput.addEventListener('input', () => {
    uiSettings.panelAlpha = clampNum(uiAlphaInput.value, 55, 100, 95);
    applyUISettings(true);
  });
  if (uiCompactInput) uiCompactInput.addEventListener('change', () => {
    uiSettings.compact = !!uiCompactInput.checked;
    applyUISettings(true);
  });
  try {
    const savedTi = JSON.parse(localStorage.getItem(THREAT_INTEL_PREFS_KEY) || '{}');
    if (savedTi && savedTi.last_ip && document.getElementById('intel-ip-input')) {
      document.getElementById('intel-ip-input').value = String(savedTi.last_ip);
    }
  } catch {}
  refreshThreatIntelConfig();
  refreshAppSettings();
  refreshInterfaceNameCache();
  refreshNodeCorrections();
  refreshAgentState();
  refreshAgentFindings();
  refreshInsights();
  refreshAlertRules();
  setInterval(refreshInsights, 5000);
  setInterval(refreshAgentState, 5000);
  setInterval(refreshAgentFindings, 12000);
  setInterval(refreshInterfaceNameCache, 15000);
  setInterval(refreshNodeCorrections, 15000);
  renderSubnetIfStatsPanel();

  fetch('/api/alerts?limit=20')
    .then(r => r.json())
    .then(arr => {
      (arr || []).slice().reverse().forEach(renderAlert);
    })
    .catch(() => {});
  // intenta cargar timeline al arrancar (si ya hay data en DB)
  initTimelineIfNeeded().then(() => {
    // si hay data, deja LIVE en "now"
    if (tMax !== null) {
      playhead = tMax;
      document.getElementById('t-now').innerText = fmtUnix(playhead);
      document.getElementById('playhead-label').innerText = fmtUnix(playhead);
    }
  });

  // keyboard shortcuts
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { closeSettingsModal(); closeIntelModal(); closeAlertSetupModal(); closeNodeOverrideModal(); }
    if (e.key === ' ') { e.preventDefault(); if (mode === 'LIVE') togglePause(); else toggleReplayPlay(); }
    if (e.key.toLowerCase() === 'c') { clearLog(); }
    if (e.key.toLowerCase() === 'r') { setMode(mode === 'LIVE' ? 'REPLAY' : 'LIVE'); }
    if (e.key.toLowerCase() === 'v') { setViewMode(currentViewMode === 'MAP' ? 'DIAGRAM' : 'MAP'); }
    if (e.key === 'ArrowLeft') { if (mode === 'REPLAY') seekSeconds(-5); }
    if (e.key === 'ArrowRight') { if (mode === 'REPLAY') seekSeconds(5); }
  });


