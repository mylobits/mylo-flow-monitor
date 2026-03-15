  // -----------------------
  // GLOBAL UI STATE
  // -----------------------
  let isPaused = false;        // live pause
  let autoPrune = true;

  let activeArcs = [];
  let activeRipples = [];
  let currentFilter = 'ALL';
  let pinnedArc = null;
  const arcAnimations = new Map();
  const rippleAnimations = new Map();
  let arcRenderQueued = false;

  const protoColors = { 'TCP': '#00ccff', 'UDP': '#ff9900', 'ICMP': '#ff00ff', 'Otro': '#ffffff' };
  const MAX_ARCS = 25;
  const MAX_RIPPLES = 25;
  const MAX_LOG = 80;
  const PANEL_PREFS_KEY = 'mylo.panel.visibility.v1';
  const UI_PREFS_KEY = 'mylo.ui.settings.v1';
  const THREAT_INTEL_PREFS_KEY = 'mylo.threat_intel.ui.v1';
  const LOG_TAB_PREFS_KEY = 'mylo.log.tab.v1';
  const VIEW_MODE_PREFS_KEY = 'mylo.view.mode.v1';
  const DIAGRAM_SUBVIEW_PREFS_KEY = 'mylo.diagram.subview.v1';
  const TOPOLOGY_MODE_PREFS_KEY = 'mylo.topology.mode.v1';
  const LOG_DRAWER_COLLAPSED_KEY = 'mylo.log.drawer.collapsed.v1';
  let uiSettings = { fontScale: 100, panelAlpha: 95, compact: false };
  let threatIntelConfig = {
    enabled: true,
    provider_shodan: true,
    provider_abuseipdb: false,
    provider_otx: false,
    has_abuseipdb_key: false,
    has_otx_key: false,
    cache_ttl_sec: 3600,
    http_timeout_sec: 3
  };
  let appSettingsConfig = {
    local_cidrs: [],
    gateway_hints: [],
    host_profiler: {
      enabled: false,
      allow_local: true,
      allow_external: false,
      connect_timeout_ms: 120,
      cache_ttl_sec: 1800,
      ports: [22, 53, 80, 123, 161, 443, 445, 3389, 8080],
    },
    wan_path: {
      enabled: true,
      wan_ip: '',
      wan_gateway_ip: '',
      wan_label: 'WAN',
      wan_gateway_label: 'WAN Gateway',
      trace_enabled: false,
      trace_cache_ttl_sec: 1800,
      trace_max_hops: 6,
      trace_timeout_sec: 1,
    },
  };
  let agentState = {
    presence: { connected: false, agent_name: '', agent_model: '', last_seen_unix: 0, role: '' },
    ui_state: { view_mode: 'MAP', last_action: '', last_action_unix: 0 },
    findings_count: 0,
  };
  let agentFindings = [];
  let currentLogTab = 'ALL';
  let logDrawerCollapsed = false;
  let focusMode = false;
  let focusSnapshot = null;
  const ALERT_RULE_SNIPPETS = {
    c2_beacon: {
      id: 'c2_beacon_suspicion',
      name: 'C2 Beacon Suspicion',
      enabled: false,
      severity: 'high',
      window_sec: 300,
      cooldown_sec: 300,
      logic: 'and',
      conditions: [
        { metric: 'flows', op: '>=', value: 40 },
        { metric: 'total_bytes', op: '<=', value: 2000000 },
        { metric: 'unique_dsts', op: '<=', value: 3 }
      ],
      tags: ['c2', 'beacon']
    },
    dns_abuse: {
      id: 'dns_abuse_spike',
      name: 'DNS Abuse Spike',
      enabled: false,
      severity: 'medium',
      window_sec: 120,
      cooldown_sec: 180,
      logic: 'and',
      conditions: [
        { metric: 'flows', op: '>=', value: 80 },
        { metric: 'unique_dsts', op: '>=', value: 25 }
      ],
      tags: ['dns', 'abuse']
    },
    lateral_movement: {
      id: 'lateral_movement_burst',
      name: 'Lateral Movement Burst',
      enabled: false,
      severity: 'high',
      window_sec: 90,
      cooldown_sec: 240,
      logic: 'and',
      conditions: [
        { metric: 'unique_dsts', op: '>=', value: 20 },
        { metric: 'unique_ports', op: '>=', value: 10 },
        { metric: 'flows', op: '>=', value: 60 }
      ],
      tags: ['lateral', 'movement']
    }
  };

  // -----------------------
  // REPLAY STATE
  // -----------------------
  let mode = 'LIVE';           // LIVE | REPLAY
  let replayPlaying = false;
  let replaySpeed = 1.0;
  let replayTimingMode = 'compressed';

  let tMin = null;             // unix secs
  let tMax = null;             // unix secs
  let playhead = null;         // unix secs (float ok)

  // cache de flows para el rango actual
  let replayBuffer = [];
  let replayIndex = 0;
  let replayBufferEnd = null;
  let replayLoading = false;
  let replayTimerId = null;

  const REPLAY_BACK_SEC = 60;
  const REPLAY_FORWARD_SEC = 180;
  const REPLAY_PREFETCH_AHEAD_SEC = 20;
  const REPLAY_SILENCE_SKIP_SEC = 2;
  const REPLAY_BASE_WAIT_MS = 30;
  const REPLAY_MAX_WAIT_MS = 450;
  let currentViewMode = 'MAP';
  let currentDiagramSubview = 'ALL';
  let currentTopologyMode = 'INTERFACE';
  let diagramSubviewStats = { total: 0, shown: 0, lan: 0, wan: 0 };
  let interfaceNameCache = {}; // exporter_ip -> { ifIndex: ifName }
  const subnetIfStats = new Map(); // subnet -> { in:Map, out:Map, seen }
  let nodeCorrections = {}; // key -> override row

  const diagramState = {
    nodes: new Map(),
    edges: new Map(),
    nodePos: new Map(),
    maxNodes: 160,
    maxEdges: 260,
    staleSec: 180,
    svg: null,
    viewport: null,
    layerLanes: null,
    layerEdges: null,
    layerNodes: null,
    layerLegend: null,
    zoom: null,
  };
  const pathInferenceState = {
    scores: new Map(), // ip -> { gw, wgw, seen }
    endpointStats: new Map(), // ip -> { ownCidr, peerCidrs:Set, seen, lastTs }
    endpointBehavior: new Map(), // ip -> traffic behavior counters
    maxEntries: 2048,
  };
  let nodeRoleOverrides = {};

