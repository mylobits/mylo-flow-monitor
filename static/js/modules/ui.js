function updateModeUI() {
    const isReplay = mode === 'REPLAY';
    const liveBtn = document.getElementById('mode-live-btn');
    const replayBtn = document.getElementById('mode-replay-btn');
    if (liveBtn && replayBtn) {
      liveBtn.classList.toggle('active', !isReplay);
      replayBtn.classList.toggle('active', isReplay);
    }

    document.querySelectorAll('.replay-control').forEach((el) => {
      el.disabled = !isReplay;
    });

    const pauseBtn = document.getElementById('pauseBtn');
    if (pauseBtn) pauseBtn.disabled = isReplay;
  }

  function getPanelPrefs() {
    try {
      return JSON.parse(localStorage.getItem(PANEL_PREFS_KEY) || '{}');
    } catch {
      return {};
    }
  }

  function setPanelVisible(id, visible, persist = true) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.toggle('panel-hidden', !visible);
    document.querySelectorAll(`.panel-toggle-btn[data-target="${id}"]`).forEach((btn) => {
      btn.classList.toggle('off', !visible);
    });
    if (persist) {
      const prefs = getPanelPrefs();
      prefs[id] = visible;
      localStorage.setItem(PANEL_PREFS_KEY, JSON.stringify(prefs));
    }
    setTimeout(() => map.resize(), 30);
  }

  function togglePanel(id) {
    const el = document.getElementById(id);
    if (!el) return;
    setPanelVisible(id, el.classList.contains('panel-hidden'));
  }

  function restorePanelPrefs() {
    const ids = ['ui-header', 'filter-bar', 'controls', 'log-panel', 'log-drawer', 'insights-panel', 'alerts-panel', 'agent-findings-panel'];
    const prefs = getPanelPrefs();
    ids.forEach((id) => {
      const visible = prefs[id] !== false;
      setPanelVisible(id, visible, false);
    });
  }

  function setLogDrawerCollapsed(collapsed, persist = true) {
    logDrawerCollapsed = !!collapsed;
    const drawer = document.getElementById('log-drawer');
    const btn = document.getElementById('log-drawer-toggle');
    if (drawer) drawer.classList.toggle('collapsed', logDrawerCollapsed);
    if (btn) btn.innerText = logDrawerCollapsed ? 'Show' : 'Hide';
    if (persist) localStorage.setItem(LOG_DRAWER_COLLAPSED_KEY, logDrawerCollapsed ? '1' : '0');
  }

  function toggleLogDrawerCollapsed() {
    setLogDrawerCollapsed(!logDrawerCollapsed);
  }

  function restoreLogDrawerState() {
    setLogDrawerCollapsed(localStorage.getItem(LOG_DRAWER_COLLAPSED_KEY) === '1', false);
  }

  function setLogTab(tabName) {
    const t = String(tabName || 'ALL').toUpperCase();
    currentLogTab = ['ALL', 'FLOWS', 'ALERTS', 'INSIGHTS'].includes(t) ? t : 'ALL';
    localStorage.setItem(LOG_TAB_PREFS_KEY, currentLogTab);

    document.querySelectorAll('#log-tabs .log-tab-btn').forEach((btn) => {
      btn.classList.toggle('active', (btn.getAttribute('data-tab') || '').toUpperCase() === currentLogTab);
    });

    const showFlows = currentLogTab === 'ALL' || currentLogTab === 'FLOWS';
    const showAlerts = currentLogTab === 'ALL' || currentLogTab === 'ALERTS';
    const showInsights = currentLogTab === 'ALL' || currentLogTab === 'INSIGHTS';

    const syncPanel = (id, visible) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.classList.toggle('panel-hidden', !visible);
      document.querySelectorAll(`.panel-toggle-btn[data-target="${id}"]`).forEach((btn) => {
        btn.classList.toggle('off', !visible);
      });
    };
    syncPanel('log-drawer', showFlows);
    syncPanel('alerts-panel', showAlerts);
    syncPanel('agent-findings-panel', showAlerts);
    syncPanel('insights-panel', showInsights);
  }

  function updateFocusModeUI() {
    const b = document.getElementById('focus-mode-btn');
    if (!b) return;
    b.classList.toggle('active', !!focusMode);
    b.innerText = focusMode ? 'FOCUS: ON' : 'FOCUS: OFF';
  }

  function toggleFocusMode() {
    const targets = ['ui-header', 'filter-bar', 'controls', 'insights-panel', 'log-panel', 'log-drawer'];
    if (!focusMode) {
      focusSnapshot = {};
      targets.forEach((id) => {
        const el = document.getElementById(id);
        focusSnapshot[id] = el ? !el.classList.contains('panel-hidden') : true;
      });
      setPanelVisible('ui-header', false);
      setPanelVisible('controls', false);
      setPanelVisible('insights-panel', false);
      setPanelVisible('log-panel', true);
      setPanelVisible('log-drawer', true);
      setPanelVisible('alerts-panel', true);
      setPanelVisible('agent-findings-panel', true);
      focusMode = true;
    } else {
      if (focusSnapshot && typeof focusSnapshot === 'object') {
        Object.keys(focusSnapshot).forEach((id) => setPanelVisible(id, !!focusSnapshot[id]));
      }
      focusMode = false;
    }
    updateFocusModeUI();
    setTimeout(() => {
      if (currentViewMode === 'MAP') map.resize();
      else renderDiagram();
    }, 40);
  }

  function restoreLogTab() {
    const saved = localStorage.getItem(LOG_TAB_PREFS_KEY) || 'ALL';
    setLogTab(saved);
  }

  function clampNum(v, min, max, fallback) {
    const n = Number(v);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, n));
  }

  function applyUISettings(syncInputs = true) {
    const scale = clampNum(uiSettings.fontScale, 85, 130, 100);
    const alpha = clampNum(uiSettings.panelAlpha, 55, 100, 95);
    document.documentElement.style.setProperty('--ui-font-scale', String((scale / 100).toFixed(2)));
    document.documentElement.style.setProperty('--panel-alpha', String((alpha / 100).toFixed(2)));
    document.body.classList.toggle('compact-ui', !!uiSettings.compact);

    if (!syncInputs) return;
    const fontInput = document.getElementById('ui-font-size');
    const alphaInput = document.getElementById('ui-panel-opacity');
    const compactInput = document.getElementById('ui-compact-toggle');
    if (fontInput) fontInput.value = String(scale);
    if (alphaInput) alphaInput.value = String(alpha);
    if (compactInput) compactInput.checked = !!uiSettings.compact;
    const fontLbl = document.getElementById('ui-font-size-label');
    const alphaLbl = document.getElementById('ui-panel-opacity-label');
    if (fontLbl) fontLbl.innerText = `${Math.round(scale)}%`;
    if (alphaLbl) alphaLbl.innerText = `${Math.round(alpha)}%`;
  }

  function loadUISettings() {
    try {
      const raw = JSON.parse(localStorage.getItem(UI_PREFS_KEY) || '{}');
      if (raw && typeof raw === 'object') {
        uiSettings.fontScale = clampNum(raw.fontScale, 85, 130, 100);
        uiSettings.panelAlpha = clampNum(raw.panelAlpha, 55, 100, 95);
        uiSettings.compact = !!raw.compact;
      }
    } catch {}
    applyUISettings(true);
  }

  function persistUISettings() {
    localStorage.setItem(UI_PREFS_KEY, JSON.stringify(uiSettings));
  }

  function loadNodeRoleOverrides() {
    if (!nodeRoleOverrides || typeof nodeRoleOverrides !== 'object') nodeRoleOverrides = {};
  }

  function persistNodeRoleOverrides() {
    // Persisted via backend app-settings (node_role_overrides).
  }

  
