function setInsight(id, value) {
    const el = document.getElementById(id);
    if (!el) return;
    el.innerText = value;
  }

  async function refreshInsights() {
    try {
      const proto = (document.getElementById('conv-proto')?.value || '').trim();
      const res = await fetch(`/api/analytics/summary?window_sec=300&limit=5&protocol=${encodeURIComponent(proto)}`);
      const js = await res.json();

      const topSrc = js.top_sources?.[0];
      const topPort = js.top_ports?.[0];
      const topCountry = js.top_countries?.[0];
      const topConv = js.top_conversations?.[0];
      const topAnomaly = js.host_anomalies?.[0];
      const flags = js.tcp_flags || {};
      const scans = js.scan_candidates || [];

      setInsight('ins-top-src', topSrc ? `${shortLabel(topSrc.src_ip)} (${formatNum(topSrc.bytes)}B)` : '-');
      setInsight('ins-top-port', topPort ? `${topPort.dst_port} (${formatNum(topPort.flows)} flows)` : '-');
      setInsight('ins-top-country', topCountry ? `${shortLabel(topCountry.country)} (${formatNum(topCountry.flows)})` : '-');
      setInsight('ins-top-conv', topConv ? `${shortLabel(topConv.src_ip)}:${topConv.src_port ?? '-'} -> ${shortLabel(topConv.dst_ip)}:${topConv.dst_port ?? '-'} (${formatNum(topConv.bytes)}B)` : '-');
      setInsight('ins-top-anomaly', topAnomaly ? `${shortLabel(topAnomaly.src_ip)} score=${topAnomaly.anomaly_score}` : '-');
      setInsight('ins-flags', `SYN ${formatNum(flags.SYN || 0)} / ACK ${formatNum(flags.ACK || 0)} / RST ${formatNum(flags.RST || 0)}`);
      setInsight('ins-scans', String(scans.length));
    } catch (e) {
      setInsight('ins-top-src', '-');
      setInsight('ins-top-port', '-');
      setInsight('ins-top-country', '-');
      setInsight('ins-top-conv', '-');
      setInsight('ins-top-anomaly', '-');
      setInsight('ins-flags', '-');
      setInsight('ins-scans', '0');
    }
  }

  function exportAnalytics(format) {
    const fmt = (format === 'csv') ? 'csv' : 'json';
    const proto = (document.getElementById('conv-proto')?.value || '').trim();
    const url = `/api/analytics/export?window_sec=300&limit=50&format=${fmt}&protocol=${encodeURIComponent(proto)}`;
    window.open(url, '_blank');
  }

  
