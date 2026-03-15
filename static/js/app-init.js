(function () {
  const base = '/static/js/';
  const scripts = [
    base + 'modules/state.js',
    base + 'modules/ui.js',
    base + 'modules/replay.js',
    base + 'modules/agent.js',
    base + 'modules/analytics.js',
    base + 'dashboard.js',
    base + 'modules/socket.js',
  ];

  function loadScript(src) {
    return new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = src;
      s.async = false;
      s.onload = () => resolve();
      s.onerror = () => reject(new Error('failed_to_load_script:' + src));
      document.body.appendChild(s);
    });
  }

  (async () => {
    for (const src of scripts) {
      await loadScript(src);
    }
  })().catch((err) => {
    console.error('[mylo/app-init]', err);
  });
})();
