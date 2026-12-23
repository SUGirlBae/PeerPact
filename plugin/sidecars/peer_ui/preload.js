// PeerUI host bridge and theme bootstrap. No credentials are read or exposed.
(() => {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;

  if (typeof window.sidecar?.fetch !== 'function') {
    window.sidecar = {
      ...(window.sidecar && typeof window.sidecar === 'object' ? window.sidecar : {}),
      fetch: (url, init) => window.fetch(url, init),
    };
  }

  const root = document.documentElement;
  const tokens = [
    'background', 'foreground', 'card', 'card-border', 'secondary',
    'secondary-foreground', 'muted', 'muted-foreground', 'placeholder',
    'border', 'primary', 'primary-foreground', 'error', 'font-family',
    'editor-font-family',
  ];
  const syncHostTokens = () => {
    try {
      if (!window.parent || window.parent === window) return;
      const hostRoot = window.parent.document?.documentElement;
      if (!hostRoot) return;
      const hostStyle = window.parent.getComputedStyle(hostRoot);
      for (const token of tokens) {
        const value = hostStyle.getPropertyValue(`--${token}`);
        if (value) root.style.setProperty(`--${token}`, value);
      }
    } catch {
      // Cross-origin hosts supply tokens through their own sidecar integration.
    }
  };

  syncHostTokens();
})();
