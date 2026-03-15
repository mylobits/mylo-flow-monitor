function renderAgentFooter() {
    const el = document.getElementById('agent-footer');
    if (!el) return;
    const p = agentState?.presence || {};
    const connected = !!p.connected;
    const name = String(p.agent_name || 'Smart Agent');
    const role = String(p.role || '').toUpperCase();
    const last = Number(p.last_seen_unix || 0);
    const ago = last ? `${Math.max(0, Math.floor(Date.now() / 1000) - last)}s` : '-';
    el.style.borderColor = connected ? 'rgba(100,220,140,.55)' : 'rgba(120,190,255,.45)';
    el.style.color = connected ? '#b6ffd0' : '#9fd3ff';
    el.innerText = connected
      ? `${name}: connected${role ? ` (${role})` : ''} | findings=${agentState.findings_count || 0} | last=${ago}`
      : 'Smart Agent: disconnected';
  }

  function renderAgentFindings() {
    const box = document.getElementById('agent-findings-container');
    if (!box) return;
    if (!Array.isArray(agentFindings) || agentFindings.length === 0) {
      box.innerHTML = '<span class="muted">No agent findings</span>';
      return;
    }
    box.innerHTML = '';
    for (const f of agentFindings.slice(0, 20)) {
      const d = document.createElement('div');
      const sev = String(f?.severity || 'medium').toLowerCase();
      d.className = `af-item ${sev === 'high' ? 'high' : ''}`;
      const t = f?.ts ? new Date(Number(f.ts) * 1000).toLocaleTimeString() : '-';
      d.innerHTML = `<b>${f?.title || 'Agent finding'}</b> <span class="muted">${t}</span><br><span class="muted">${f?.ip || '-'} zone=${f?.zone || '-'} score=${f?.score ?? '-'} sev=${sev}</span><br><span class="muted">${f?.summary || ''}</span>`;
      box.appendChild(d);
    }
  }

  async function refreshAgentState() {
    try {
      const res = await fetch('/api/agent/state');
      const js = await res.json();
      if (js?.ok && js?.state) {
        agentState = { ...agentState, ...(js.state || {}) };
        renderAgentFooter();
      }
    } catch {}
  }

  async function refreshAgentFindings() {
    try {
      const res = await fetch('/api/agent/findings?limit=30');
      const js = await res.json();
      if (js?.ok && Array.isArray(js.items)) {
        agentFindings = js.items;
        agentState.findings_count = js.items.length;
        renderAgentFindings();
        renderAgentFooter();
      }
    } catch {}
  }

  
