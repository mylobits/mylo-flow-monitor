  function setMode(newMode) {
    mode = newMode;
    document.getElementById('mode-label').innerText = mode;
    updateModeUI();

    if (mode === 'LIVE') {
      replayPlaying = false;
      stopReplayLoop();
      document.getElementById('btn-play').innerText = 'PLAY';
      document.getElementById('status').innerText = 'LIVE FEED ACTIVE';
    } else {
      // REPLAY
      isPaused = false; // live pause no aplica, pero lo dejamos limpio
      document.getElementById('pauseBtn').innerText = 'PAUSE LIVE';
      document.getElementById('pauseBtn').classList.remove('paused');

      replayPlaying = false;
      stopReplayLoop();
      document.getElementById('btn-play').innerText = 'PLAY';
      document.getElementById('status').innerText = 'REPLAY LOADING...';

      // limpiar UI para no mezclar
      clearLog(true);

      // cargar timeline si hace falta
      initTimelineIfNeeded().then(async () => {
        if (tMin === null || tMax === null) return;

        // entrar en replay un poco antes del final para que PLAY tenga continuidad
        playhead = Math.max(tMin, tMax - 30);
        syncTimelineUI();
        const loaded = await preloadAroundPlayhead(REPLAY_BACK_SEC, REPLAY_FORWARD_SEC);
        document.getElementById('status').innerText = loaded > 0 ? 'REPLAY READY' : 'REPLAY: NO FLOWS IN WINDOW';
      });
    }
  }

  function setSpeedFromUI() {
    replaySpeed = Number(document.getElementById('speed').value || '1');
    document.getElementById('speed-label').innerText = `${replaySpeed}x`;
  }

  function setReplayTimingFromUI() {
    const modeValue = String(document.getElementById('timing-mode').value || 'compressed');
    replayTimingMode = modeValue === 'realtime' ? 'realtime' : 'compressed';
    document.getElementById('timing-label').innerText = replayTimingMode === 'realtime' ? 'Real-time' : 'Compressed';
  }

  async function toggleReplayPlay() {
    if (mode !== 'REPLAY') return;

    if (!replayPlaying && tMax !== null && playhead !== null && playhead >= tMax) {
      playhead = Math.max(tMin ?? playhead, tMax - 30);
      clearLog(true);
      syncTimelineUI();
      await preloadAroundPlayhead(REPLAY_BACK_SEC, REPLAY_FORWARD_SEC);
    }

    if (!replayPlaying && replayLoading) {
      document.getElementById('status').innerText = 'REPLAY LOADING...';
      while (replayLoading) {
        await new Promise((resolve) => setTimeout(resolve, 40));
      }
    }

    if (!replayPlaying && replayBuffer.length === 0) {
      const loaded = await preloadAroundPlayhead(REPLAY_BACK_SEC, REPLAY_FORWARD_SEC);
      if (!loaded) {
        document.getElementById('status').innerText = 'REPLAY: NO FLOWS IN WINDOW';
        return;
      }
    }

    if (!replayPlaying && replayIndex < replayBuffer.length && playhead !== null) {
      const nextTs = Number(replayBuffer[replayIndex].unix_secs);
      if (Number.isFinite(nextTs) && (nextTs - playhead) > 2) {
        playhead = Math.max(tMin ?? playhead, nextTs - 0.2);
        syncTimelineUI();
      }
    }

    replayPlaying = !replayPlaying;
    document.getElementById('btn-play').innerText = replayPlaying ? 'PAUSE' : 'PLAY';
    document.getElementById('status').innerText = replayPlaying ? 'REPLAY PLAYING' : 'REPLAY PAUSED';

    if (replayPlaying) {
      startReplayLoop();
    } else {
      stopReplayLoop();
    }
  }

  function seekSeconds(delta) {
    if (mode !== 'REPLAY' || playhead === null) return;
    playhead = clamp(playhead + delta, tMin ?? playhead, tMax ?? playhead);
    replayPlaying = false;
    stopReplayLoop();
    document.getElementById('btn-play').innerText = 'PLAY';
    clearLog(true);
    syncTimelineUI();
    preloadAroundPlayhead(REPLAY_BACK_SEC, REPLAY_FORWARD_SEC);
    document.getElementById('status').innerText = 'REPLAY SEEK';
  }

  function onTimelineScrub() {
    if (mode !== 'REPLAY') return;
    const v = Number(document.getElementById('timeline').value);
    playhead = v;
    replayPlaying = false;
    stopReplayLoop();
    document.getElementById('btn-play').innerText = 'PLAY';
    clearLog(true);
    syncTimelineUI();
    preloadAroundPlayhead(REPLAY_BACK_SEC, REPLAY_FORWARD_SEC);
    document.getElementById('status').innerText = 'REPLAY SCRUB';
  }

  function clamp(v, min, max) {
    return Math.max(min, Math.min(max, v));
  }

  function fmtUnix(u) {
    if (!u) return '-';
    const d = new Date(u * 1000);
    return d.toLocaleString();
  }

  function syncTimelineUI() {
    document.getElementById('playhead-label').innerText = fmtUnix(playhead);
    document.getElementById('t-now').innerText = fmtUnix(playhead);
    if (playhead !== null) {
      document.getElementById('timeline').value = String(Math.floor(playhead));
    }
  }

  async function initTimelineIfNeeded() {
    if (tMin !== null && tMax !== null) return;

    const res = await fetch('/api/timeline');
    const js = await res.json();

    tMin = js.min ?? null;
    tMax = js.max ?? null;

    const timeline = document.getElementById('timeline');
    if (tMin === null || tMax === null) {
      timeline.min = "0"; timeline.max = "0"; timeline.value = "0";
      document.getElementById('t-min').innerText = '-';
      document.getElementById('t-max').innerText = '-';
      document.getElementById('status').innerText = 'REPLAY: NO DATA';
      return;
    }

    timeline.min = String(tMin);
    timeline.max = String(tMax);
    timeline.value = String(tMax);

    document.getElementById('t-min').innerText = fmtUnix(tMin);
    document.getElementById('t-max').innerText = fmtUnix(tMax);

    playhead = tMax;
    syncTimelineUI();
  }

  async function preloadAroundPlayhead(secondsBack, secondsForward = 0) {
    if (tMin === null || tMax === null || playhead === null) return 0;

    const start = clamp(Math.floor(playhead - secondsBack), tMin, tMax);
    const end   = clamp(Math.floor(playhead + secondsForward), tMin, tMax);

    const url = `/api/flows/range?start_unix=${start}&end_unix=${end}&limit=20000`;
    replayLoading = true;
    let flows = [];
    try {
      const res = await fetch(url);
      flows = await res.json();
    } catch (e) {
      replayLoading = false;
      document.getElementById('status').innerText = 'REPLAY LOAD ERROR';
      return 0;
    }

    replayBuffer = (flows || [])
      .filter(f => f && f.unix_secs !== null && f.unix_secs !== undefined)
      .sort((a,b) => (a.unix_secs - b.unix_secs) || (a.id - b.id));

    replayBufferEnd = replayBuffer.length ? replayBuffer[replayBuffer.length - 1].unix_secs : end;
    replayLoading = false;

    replayIndex = 0;
    while (replayIndex < replayBuffer.length && replayBuffer[replayIndex].unix_secs < playhead) {
      replayIndex++;
    }
    return replayBuffer.length;
  }

  function stopReplayLoop() {
    if (replayTimerId) {
      clearTimeout(replayTimerId);
      replayTimerId = null;
    }
  }

  function scheduleReplayStep(delayMs) {
    stopReplayLoop();
    replayTimerId = setTimeout(replayStep, Math.max(0, delayMs));
  }

  function startReplayLoop() {
    stopReplayLoop();
    scheduleReplayStep(0);
  }

  function computeReplayWaitMs(gapSec) {
    if (!(gapSec > 0)) return 0;

    if (replayTimingMode === 'realtime') {
      // Reproduce respetando los gaps reales (acelerado por speed).
      return Math.max(
        REPLAY_BASE_WAIT_MS,
        Math.min(15000, (gapSec * 1000) / Math.max(0.25, replaySpeed))
      );
    }

    // Compressed: timeline de eventos con saltos de silencio.
    let waitMs = Math.min(
      REPLAY_MAX_WAIT_MS,
      Math.max(REPLAY_BASE_WAIT_MS, (gapSec * 120) / Math.max(0.25, replaySpeed))
    );
    if (gapSec > REPLAY_SILENCE_SKIP_SEC) waitMs = REPLAY_BASE_WAIT_MS;
    return waitMs;
  }

  async function replayStep() {
    if (!replayPlaying || mode !== 'REPLAY') return;

    if (replayLoading) {
      scheduleReplayStep(REPLAY_BASE_WAIT_MS);
      return;
    }

    if (replayIndex >= replayBuffer.length) {
      if (
        !replayLoading &&
        tMax !== null &&
        playhead !== null &&
        playhead < tMax &&
        replayBufferEnd !== null &&
        playhead >= (replayBufferEnd - REPLAY_PREFETCH_AHEAD_SEC)
      ) {
        await preloadForwardWindow(REPLAY_FORWARD_SEC);
      }

      if (replayIndex >= replayBuffer.length) {
        replayPlaying = false;
        stopReplayLoop();
        document.getElementById('btn-play').innerText = 'PLAY';
        document.getElementById('status').innerText = 'REPLAY END';
        return;
      }
    }

    const nextTs = Number(replayBuffer[replayIndex]?.unix_secs);
    if (!Number.isFinite(nextTs)) {
      replayIndex++;
      scheduleReplayStep(REPLAY_BASE_WAIT_MS);
      return;
    }

    const currentTs = Number.isFinite(playhead) ? Number(playhead) : nextTs;
    const gapSec = Math.max(0, nextTs - currentTs);
    let waitMs = 0;

    waitMs = computeReplayWaitMs(gapSec);

    playhead = nextTs;
    syncTimelineUI();

    let rendered = 0;
    const maxPerStep = 250;
    while (replayIndex < replayBuffer.length && Number(replayBuffer[replayIndex].unix_secs) <= nextTs && rendered < maxPerStep) {
      const f = replayBuffer[replayIndex];
      replayIndex++;
      rendered++;

      if (!passesIpFilter(f)) continue;
      const proto = normalizeProto(f.protocol);
      if (currentFilter !== 'ALL' && proto !== currentFilter) continue;

      insertLogEntry(f);
      renderFlowVisual(f);
    }

    if (
      !replayLoading &&
      tMax !== null &&
      playhead < tMax &&
      replayBufferEnd !== null &&
      playhead >= (replayBufferEnd - REPLAY_PREFETCH_AHEAD_SEC)
    ) {
      preloadForwardWindow(REPLAY_FORWARD_SEC);
    }

    if (tMax !== null && playhead >= tMax) {
      replayPlaying = false;
      stopReplayLoop();
      document.getElementById('btn-play').innerText = 'PLAY';
      document.getElementById('status').innerText = 'REPLAY END';
      return;
    }

    scheduleReplayStep(waitMs);
  }

  async function preloadForwardWindow(secondsForward) {
    if (tMin === null || tMax === null || playhead === null || replayLoading) return;

    const startBase = replayBufferEnd !== null ? Math.floor(replayBufferEnd) : Math.floor(playhead);
    const start = clamp(startBase, tMin, tMax);
    const end   = clamp(Math.floor(playhead + secondsForward), tMin, tMax);
    if (end <= start) return;

    const url = `/api/flows/range?start_unix=${start}&end_unix=${end}&limit=20000`;
    replayLoading = true;
    let flows = [];
    try {
      const res = await fetch(url);
      flows = await res.json();
    } catch (e) {
      replayLoading = false;
      return;
    }

    const next = (flows || [])
      .filter(f => f && f.unix_secs !== null && f.unix_secs !== undefined)
      .sort((a,b) => (a.unix_secs - b.unix_secs) || (a.id - b.id));

    const seen = new Set(replayBuffer.map(x => x.id));
    for (const f of next) {
      if (!seen.has(f.id)) replayBuffer.push(f);
    }
    replayBuffer.sort((a,b) => (a.unix_secs - b.unix_secs) || (a.id - b.id));
    replayBufferEnd = replayBuffer.length ? replayBuffer[replayBuffer.length - 1].unix_secs : replayBufferEnd;
    replayLoading = false;
  }

  // -----------------------
