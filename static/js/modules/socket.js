  // SOCKET LIVE
  // -----------------------
  const socket = io();

  socket.on('pps_update', (data) => {
    const el = document.getElementById('pps-counter');
    el.innerText = data.pps ?? 0;
    const v = Number(data.pps ?? 0);
    el.style.color = v > 150 ? "var(--danger)" : "var(--neon)";
  });

  socket.on('new_connection', (data) => {
    if (mode !== 'LIVE') return;
    if (isPaused) return;

    const proto = normalizeProto(data.protocol);
    if (currentFilter !== 'ALL' && proto !== currentFilter) return;
    if (!passesIpFilter(data)) return;

    document.getElementById('status').innerText = "LIVE FEED ACTIVE";

    insertLogEntry(data);
    renderFlowVisual(data);

    // timeline min/max cambia con el tiempo: refresca ocasionalmente
    maybeRefreshTimeline();
  });

  socket.on('new_alert', (alert) => {
    renderAlert(alert || {});
  });

  socket.on('agent_presence_update', (presence) => {
    agentState.presence = { ...(agentState.presence || {}), ...(presence || {}) };
    renderAgentFooter();
  });

  socket.on('agent_finding', (finding) => {
    if (!finding || typeof finding !== 'object') return;
    agentFindings = [finding, ...agentFindings.filter((x) => String(x?.id) !== String(finding.id))].slice(0, 50);
    agentState.findings_count = agentFindings.length;
    renderAgentFindings();
    renderAgentFooter();
  });

  socket.on('agent_findings_cleared', () => {
    agentFindings = [];
    agentState.findings_count = 0;
    renderAgentFindings();
    renderAgentFooter();
  });

  socket.on('agent_ui_action', (payload) => {
    const action = payload?.action || {};
    const uiState = payload?.ui_state || {};
    if (uiState && typeof uiState === 'object') {
      agentState.ui_state = { ...(agentState.ui_state || {}), ...uiState };
    }
    const a = String(action?.action || '').trim().toLowerCase();
    const view = String(action?.view_mode || '').trim().toUpperCase();
    if (a === 'set_view_mode' || view) {
      setViewMode(view === 'DIAGRAM' ? 'DIAGRAM' : 'MAP');
    }
    if (a === 'set_status_message') {
      const m = String(action?.message || '').trim();
      if (m) document.getElementById('status').innerText = m.slice(0, 160);
    }
    renderAgentFooter();
  });

  let lastTimelineRefreshMs = 0;
  async function maybeRefreshTimeline() {
    const now = performance.now();
    if (now - lastTimelineRefreshMs < 5000) return; // cada 5s
    lastTimelineRefreshMs = now;

    try {
      const res = await fetch('/api/timeline');
      const js = await res.json();
      if (js && js.min && js.max) {
        tMin = js.min; tMax = js.max;

        const timeline = document.getElementById('timeline');
        timeline.min = String(tMin);
        timeline.max = String(tMax);

        document.getElementById('t-min').innerText = fmtUnix(tMin);
        document.getElementById('t-max').innerText = fmtUnix(tMax);

        if (mode === 'LIVE') {
          // en LIVE, playhead solo es informativo: apunta al final
          playhead = tMax;
          document.getElementById('t-now').innerText = fmtUnix(playhead);
          document.getElementById('playhead-label').innerText = fmtUnix(playhead);
        }
      }
    } catch {}
  }

  // -----------------------
