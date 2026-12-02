/* ============================================================================
   PIRATE RADIO v0.2.0 — Unified Persistent Navigation Shell & Theme Studio
   Automatically mounts consistent SVG branding, app switcher, live Inbox badge,
   and customizable Theme & Wallpaper engine across every web app.
   ============================================================================ */
(function () {
  if (window.__PR_SHELL_LOADED__) return;
  window.__PR_SHELL_LOADED__ = true;

  const STORAGE_KEY = 'pirate_radio_theme_v1';
  const DEFAULT_THEME = {
    preset: 'citadel',
    accent: '',
    bg_mode: 'none',       // 'none' | 'preset' | 'custom'
    bg_preset: 'aurora',   // 'aurora' | 'sunset' | 'deep-sea' | 'void-pulse'
    bg_url: '',            // '/blob/<cid>' or safe https/http image URL
    bg_blur: 0,            // 0..24 px
    bg_dim: 55,            // 0..90 %
    glass_alpha: 86,       // 45..98 %
    font: 'sans',          // 'sans' | 'mono' | 'serif'
    glow: true,
    scanlines: false
  };

  const PRESETS = [
    { id: 'citadel',   name: 'Midnight Citadel', grad: 'linear-gradient(135deg,#0b0e17,#6366f1,#f59e0b)' },
    { id: 'cyber',     name: 'Neon Wave',        grad: 'linear-gradient(135deg,#080518,#06b6d4,#ec4899)' },
    { id: 'phosphor',  name: 'CRT Phosphor',     grad: 'linear-gradient(135deg,#050a07,#22c55e,#eab308)' },
    { id: 'corsair',   name: 'Crimson Corsair',  grad: 'linear-gradient(135deg,#12090c,#f43f5e,#fbbf24)' },
    { id: 'nordic',    name: 'Arctic Mesh',      grad: 'linear-gradient(135deg,#0f172a,#38bdf8,#34d399)' },
    { id: 'parchment', name: 'Solar Parchment',  grad: 'linear-gradient(135deg,#f3efe6,#4f46e5,#d97706)' }
  ];

  const BG_PRESETS = [
    { id: 'aurora',     name: 'Aurora Mesh' },
    { id: 'sunset',     name: 'Corsair Sunset' },
    { id: 'deep-sea',   name: 'Deep Sea' },
    { id: 'void-pulse', name: 'Void Pulse' }
  ];

  const NAV_ITEMS = [
    { id: 'spaces',   label: 'Spaces',    icon: '💬', href: '/' },
    { id: 'inbox',    label: 'Inbox',     icon: '📬', href: '/inbox', badge: true },
    { id: 'live',     label: 'Live',      icon: '📡', href: '/apps/live' },
    { id: 'tube',     label: 'Tube',      icon: '📺', href: '/apps/tube' },
    { id: 'sound',    label: 'Sound',     icon: '🎵', href: '/apps/sound' },
    { id: 'cove',     label: 'Cove',      icon: '🏴‍☠️', href: '/apps/cove' },
    { id: 'forge',    label: 'Forge',     icon: '🐙', href: '/apps/forge' },
    { id: 'wiki',     label: 'Wiki',      icon: '📚', href: '/apps/wiki' },
    { id: 'tomatoes', label: 'Reviews',   icon: '🐚', href: '/apps/tomatoes' },
    { id: 'stash',    label: 'Stash',     icon: '📦', href: '/apps/stash' },
    { id: 'paste',    label: 'DeadDrop',  icon: '📋', href: '/apps/paste' },
    { id: 'curation', label: 'Filters',   icon: '🎛️', href: '/apps/curation' },
    { id: 'portal',   label: 'Portal',    icon: '🌐', href: '/portal' },
    { id: 'storage',  label: 'Vault',     icon: '💾', href: '/storage' }
  ];

  const LOGO_SVG = `
    <svg class="pr-shell-logo" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <defs>
        <linearGradient id="prLogoGrad" x1="2" y1="2" x2="34" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="var(--pr-accent, #6366f1)"/>
          <stop offset="100%" stop-color="var(--pr-accent-2, #f59e0b)"/>
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="32" height="32" rx="9" fill="url(#prLogoGrad)" fill-opacity="0.16" stroke="url(#prLogoGrad)" stroke-width="1.8"/>
      <path d="M10.5 11.5C7.2 14.8 7.2 21.2 10.5 24.5" stroke="url(#prLogoGrad)" stroke-width="2" stroke-linecap="round"/>
      <path d="M25.5 11.5C28.8 14.8 28.8 21.2 25.5 24.5" stroke="url(#prLogoGrad)" stroke-width="2" stroke-linecap="round"/>
      <path d="M13.8 14.2C11.9 16.2 11.9 19.8 13.8 21.8" stroke="url(#prLogoGrad)" stroke-width="2" stroke-linecap="round"/>
      <path d="M22.2 14.2C24.1 16.2 24.1 19.8 22.2 21.8" stroke="url(#prLogoGrad)" stroke-width="2" stroke-linecap="round"/>
      <circle cx="18" cy="18" r="2.7" fill="url(#prLogoGrad)"/>
      <path d="M18 21.2V28.5M14.5 28.5H21.5" stroke="url(#prLogoGrad)" stroke-width="2" stroke-linecap="round"/>
    </svg>`;

  function safeBgUrl(raw) {
    if (!raw || typeof raw !== 'string') return '';
    const s = raw.trim();
    if (!s) return '';
    if (/^\/blob\/[a-fA-F0-9]{64}$/.test(s)) return s;
    if (/^[a-fA-F0-9]{64}$/.test(s)) return '/blob/' + s;
    if (/^https?:\/\/[^\s"'<>\\]+$/i.test(s)) return s;
    return '';
  }

  function loadLocalTheme() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) return Object.assign({}, DEFAULT_THEME, JSON.parse(raw));
    } catch (_) {}
    return Object.assign({}, DEFAULT_THEME);
  }

  function saveLocalTheme(t) {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(t)); } catch (_) {}
  }

  let currentTheme = loadLocalTheme();

  function ensureBgLayers() {
    if (!document.body) return;
    if (!document.getElementById('pr-bg-canvas')) {
      const c = document.createElement('div');
      c.id = 'pr-bg-canvas';
      document.body.prepend(c);
    }
    if (!document.getElementById('pr-bg-overlay')) {
      const o = document.createElement('div');
      o.id = 'pr-bg-overlay';
      document.body.prepend(o);
    }
  }

  function applyTheme(t) {
    currentTheme = Object.assign({}, DEFAULT_THEME, t || {});
    const root = document.documentElement;
    root.setAttribute('data-pr-theme', currentTheme.preset || 'citadel');
    root.setAttribute('data-pr-font', currentTheme.font || 'sans');
    root.setAttribute('data-pr-glow', currentTheme.glow ? '1' : '0');
    root.setAttribute('data-pr-scanlines', currentTheme.scanlines ? '1' : '0');

    if (currentTheme.accent && /^#[0-9a-fA-F]{6}$/.test(currentTheme.accent)) {
      root.style.setProperty('--pr-accent', currentTheme.accent);
      root.style.setProperty('--pr-accent-glow', currentTheme.accent + '66');
    } else {
      root.style.removeProperty('--pr-accent');
      root.style.removeProperty('--pr-accent-glow');
    }

    const blur = Math.max(0, Math.min(24, Number(currentTheme.bg_blur) || 0));
    const dim = Math.max(0, Math.min(90, Number(currentTheme.bg_dim) || 55)) / 100;
    const glass = Math.max(45, Math.min(98, Number(currentTheme.glass_alpha) || 86)) / 100;
    root.style.setProperty('--pr-bg-blur', blur + 'px');
    root.style.setProperty('--pr-bg-dim', String(dim));
    root.style.setProperty('--pr-glass-alpha', String(glass));

    ensureBgLayers();
    const canvas = document.getElementById('pr-bg-canvas');
    if (currentTheme.bg_mode === 'preset') {
      root.setAttribute('data-pr-has-bg', '1');
      root.setAttribute('data-pr-bg-preset', currentTheme.bg_preset || 'aurora');
      if (canvas) canvas.style.backgroundImage = '';
    } else if (currentTheme.bg_mode === 'custom') {
      const safeUrl = safeBgUrl(currentTheme.bg_url);
      if (safeUrl) {
        root.setAttribute('data-pr-has-bg', '1');
        root.removeAttribute('data-pr-bg-preset');
        if (canvas) canvas.style.backgroundImage = `url("${safeUrl}")`;
      } else {
        root.setAttribute('data-pr-has-bg', '0');
        root.removeAttribute('data-pr-bg-preset');
        if (canvas) canvas.style.backgroundImage = 'none';
      }
    } else {
      root.setAttribute('data-pr-has-bg', '0');
      root.removeAttribute('data-pr-bg-preset');
      if (canvas) canvas.style.backgroundImage = 'none';
    }
    saveLocalTheme(currentTheme);
  }

  async function persistThemeToNode(t) {
    try {
      await fetch('/api/theme', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(t)
      });
    } catch (_) {}
  }

  function detectActiveApp() {
    const attr = document.body && document.body.getAttribute('data-pr-app');
    if (attr) return attr;
    const p = location.pathname;
    if (p === '/' || p === '/spaces') return 'spaces';
    if (p.startsWith('/inbox') || p.startsWith('/apps/inbox')) return 'inbox';
    if (p.startsWith('/portal')) return 'portal';
    if (p.startsWith('/storage')) return 'storage';
    if (p.startsWith('/search')) return 'portal';
    const m = p.match(/^\/apps\/([a-z0-9_-]+)/i);
    return m ? m[1].toLowerCase() : 'spaces';
  }

  function esc(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function mountUnifiedShell() {
    if (!document.body || document.getElementById('pr-shell-bar')) return;
    ensureBgLayers();
    applyTheme(currentTheme);

    const activeApp = detectActiveApp();
    document.body.setAttribute('data-pr-app', activeApp);
    document.body.setAttribute('data-pr-shell', 'mounted');

    const bar = document.createElement('header');
    bar.id = 'pr-shell-bar';
    bar.className = 'pr-shell-bar';

    const navHtml = NAV_ITEMS.map(item => {
      const isAct = item.id === activeApp ? ' active' : '';
      const badgeHtml = item.badge
        ? '<span id="pr-shell-inbox-badge" class="pr-unread-pill hidden">0</span>'
        : '';
      return `<a class="pr-nav-link${isAct}" href="${item.href}" data-pr-nav="${item.id}"><span class="pr-nav-ico">${item.icon}</span><span>${item.label}</span>${badgeHtml}</a>`;
    }).join('');

    bar.innerHTML = `
      <a class="pr-shell-brand" href="/" title="Pirate Radio — Sovereign P2P Mesh">
        ${LOGO_SVG}
        <span class="pr-shell-wordmark">
          <span class="pr-shell-title">PIRATE RADIO</span>
          <span class="pr-shell-ver">BETA v0.2.0</span>
        </span>
      </a>
      <nav class="pr-shell-nav" aria-label="Pirate Radio Apps">${navHtml}</nav>
      <div class="pr-shell-right">
        <button type="button" class="pr-shell-btn" id="pr-open-theme-btn" title="Theme & Wallpaper Studio">🎨 <span>Theme</span></button>
        <a class="pr-shell-btn pr-shell-id" id="pr-shell-id-pill" href="/inbox" title="Your Sovereign Inbox Address">
          <span>✉️</span><span id="pr-shell-handle">…</span><span class="pr-shell-id-domain" style="opacity:0.65;">@pirate.radio</span>
        </a>
      </div>
    `;
    document.body.prepend(bar);

    mountThemeDrawer();
    document.getElementById('pr-open-theme-btn').addEventListener('click', openThemeDrawer);
    refreshIdentityAndInboxBadge();
    setInterval(refreshIdentityAndInboxBadge, 15000);

    // Sync persisted node theme on startup (if server has a newer saved theme)
    fetch('/api/theme')
      .then(r => (r.ok ? r.json() : null))
      .then(data => {
        if (data && data.theme && data.customized) {
          applyTheme(data.theme);
          syncDrawerInputs();
        }
      })
      .catch(() => {});
  }

  async function refreshIdentityAndInboxBadge() {
    try {
      const r = await fetch('/api/inbox/summary');
      if (r.ok) {
        const d = await r.json();
        const hEl = document.getElementById('pr-shell-handle');
        if (hEl && d.handle) hEl.textContent = d.handle;
        const pill = document.getElementById('pr-shell-id-pill');
        if (pill && d.address) pill.title = `Sovereign Address: ${d.address} — Click to open Unified Inbox`;
        const badge = document.getElementById('pr-shell-inbox-badge');
        if (badge) {
          const cnt = Number(d.unread_total || 0);
          if (cnt > 0) {
            badge.textContent = cnt > 99 ? '99+' : String(cnt);
            badge.classList.remove('hidden');
          } else {
            badge.classList.add('hidden');
          }
        }
        return;
      }
    } catch (_) {}
    // Fallback to auth status if signed out or public gateway
    try {
      const r = await fetch('/api/auth/status');
      if (r.ok) {
        const d = await r.json();
        const hEl = document.getElementById('pr-shell-handle');
        if (hEl) hEl.textContent = d.handle || 'guest';
      }
    } catch (_) {}
  }

  function mountThemeDrawer() {
    if (document.getElementById('pr-theme-drawer')) return;
    const backdrop = document.createElement('div');
    backdrop.id = 'pr-drawer-backdrop';
    backdrop.className = 'pr-drawer-backdrop';
    backdrop.addEventListener('click', closeThemeDrawer);

    const drawer = document.createElement('aside');
    drawer.id = 'pr-theme-drawer';
    drawer.className = 'pr-theme-drawer';
    drawer.setAttribute('aria-label', 'Theme & Background Studio');

    const swatches = PRESETS.map(p => `
      <button type="button" class="pr-swatch" data-preset="${p.id}">
        <span class="pr-swatch-dot" style="background:${p.grad};"></span>
        <span>${esc(p.name)}</span>
      </button>
    `).join('');

    const bgPresetOpts = BG_PRESETS.map(b =>
      `<option value="${b.id}">${esc(b.name)}</option>`
    ).join('');

    drawer.innerHTML = `
      <div class="pr-drawer-head">
        <h3>🎨 Theme &amp; Background Studio</h3>
        <button type="button" class="pr-drawer-btn" id="pr-close-theme-btn">✕</button>
      </div>
      <div class="pr-drawer-body">
        <div>
          <div class="pr-sec-label">Color Theme Preset</div>
          <div class="pr-swatch-grid" id="pr-swatch-grid">${swatches}</div>
        </div>

        <div class="pr-drawer-row">
          <label for="pr-accent-pick">Custom Accent Color</label>
          <div style="display:flex;gap:6px;align-items:center;">
            <input type="color" id="pr-accent-pick" value="#6366f1">
            <button type="button" class="pr-drawer-btn" id="pr-accent-clear" title="Use preset default">Auto</button>
          </div>
        </div>

        <div>
          <div class="pr-sec-label">Background &amp; Wallpaper</div>
          <select id="pr-bg-mode">
            <option value="none">Solid Theme Surface</option>
            <option value="preset">Animated Mesh Gradient</option>
            <option value="custom">Custom Image / GIF / BLAKE3 CID</option>
          </select>
          <div id="pr-bg-preset-wrap" style="margin-top:8px;display:none;">
            <select id="pr-bg-preset">${bgPresetOpts}</select>
          </div>
          <div id="pr-bg-custom-wrap" style="margin-top:8px;display:none;flex-direction:column;gap:8px;">
            <input type="text" id="pr-bg-url" placeholder="/blob/<64-hex-cid> or https://... image URL">
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
              <label class="pr-drawer-btn primary" style="cursor:pointer;">
                📁 Upload Wallpaper
                <input type="file" id="pr-bg-file" accept="image/*" style="display:none;">
              </label>
              <button type="button" class="pr-drawer-btn" id="pr-bg-apply-url">Apply URL</button>
              <button type="button" class="pr-drawer-btn" id="pr-bg-clear">Clear</button>
            </div>
            <div class="pr-drawer-status" id="pr-bg-status"></div>
          </div>
        </div>

        <div>
          <div class="pr-sec-label">Glass &amp; Backdrop Tuning</div>
          <div style="display:flex;flex-direction:column;gap:10px;">
            <div class="pr-drawer-row">
              <span>Background Dim (<strong id="pr-dim-val">55%</strong>)</span>
              <input type="range" id="pr-bg-dim" min="0" max="90" value="55">
            </div>
            <div class="pr-drawer-row">
              <span>Background Blur (<strong id="pr-blur-val">0px</strong>)</span>
              <input type="range" id="pr-bg-blur" min="0" max="24" value="0">
            </div>
            <div class="pr-drawer-row">
              <span>Card Glass Opacity (<strong id="pr-glass-val">86%</strong>)</span>
              <input type="range" id="pr-glass-alpha" min="45" max="98" value="86">
            </div>
          </div>
        </div>

        <div>
          <div class="pr-sec-label">Typography &amp; Visual Spice</div>
          <div style="display:flex;flex-direction:column;gap:10px;">
            <select id="pr-font-sel">
              <option value="sans">Modern Sans (Clean UI)</option>
              <option value="mono">Cyber Monospace</option>
              <option value="serif">Editorial Serif</option>
            </select>
            <label class="pr-drawer-row" style="cursor:pointer;">
              <span>✨ Ambient Accent Glow</span>
              <input type="checkbox" id="pr-glow-chk">
            </label>
            <label class="pr-drawer-row" style="cursor:pointer;">
              <span>📺 Subtle CRT Scanlines</span>
              <input type="checkbox" id="pr-scan-chk">
            </label>
          </div>
        </div>

        <div style="display:flex;gap:8px;padding-top:6px;border-top:1px solid var(--pr-border);">
          <button type="button" class="pr-drawer-btn primary" id="pr-theme-save" style="flex:1;">💾 Save Across All Apps</button>
          <button type="button" class="pr-drawer-btn" id="pr-theme-reset">Reset</button>
        </div>
        <div class="pr-drawer-status" id="pr-theme-save-msg"></div>
      </div>
    `;

    document.body.appendChild(backdrop);
    document.body.appendChild(drawer);

    document.getElementById('pr-close-theme-btn').addEventListener('click', closeThemeDrawer);

    document.getElementById('pr-swatch-grid').addEventListener('click', e => {
      const btn = e.target.closest('.pr-swatch');
      if (!btn) return;
      currentTheme.preset = btn.getAttribute('data-preset');
      applyTheme(currentTheme);
      syncDrawerInputs();
      persistThemeToNode(currentTheme);
    });

    document.getElementById('pr-accent-pick').addEventListener('input', e => {
      currentTheme.accent = e.target.value;
      applyTheme(currentTheme);
    });
    document.getElementById('pr-accent-clear').addEventListener('click', () => {
      currentTheme.accent = '';
      applyTheme(currentTheme);
      persistThemeToNode(currentTheme);
    });

    document.getElementById('pr-bg-mode').addEventListener('change', e => {
      currentTheme.bg_mode = e.target.value;
      applyTheme(currentTheme);
      syncDrawerInputs();
      persistThemeToNode(currentTheme);
    });
    document.getElementById('pr-bg-preset').addEventListener('change', e => {
      currentTheme.bg_preset = e.target.value;
      applyTheme(currentTheme);
      persistThemeToNode(currentTheme);
    });
    document.getElementById('pr-bg-apply-url').addEventListener('click', () => {
      const raw = document.getElementById('pr-bg-url').value.trim();
      const safe = safeBgUrl(raw);
      const st = document.getElementById('pr-bg-status');
      if (!safe) {
        st.textContent = 'Enter a valid /blob/<64-hex-cid> or https:// image URL.';
        return;
      }
      currentTheme.bg_mode = 'custom';
      currentTheme.bg_url = safe;
      st.textContent = 'Wallpaper applied!';
      applyTheme(currentTheme);
      persistThemeToNode(currentTheme);
    });
    document.getElementById('pr-bg-clear').addEventListener('click', () => {
      currentTheme.bg_url = '';
      currentTheme.bg_mode = 'none';
      document.getElementById('pr-bg-url').value = '';
      document.getElementById('pr-bg-status').textContent = 'Wallpaper cleared.';
      applyTheme(currentTheme);
      syncDrawerInputs();
      persistThemeToNode(currentTheme);
    });
    document.getElementById('pr-bg-file').addEventListener('change', async e => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const st = document.getElementById('pr-bg-status');
      st.textContent = 'Uploading wallpaper to local BLAKE3 vault...';
      try {
        const fd = new FormData();
        fd.append('file', file);
        const r = await fetch('/api/upload/image', { method: 'POST', body: fd });
        const d = await r.json();
        if (!r.ok || !d.cid) throw new Error(d.error || 'Upload failed');
        currentTheme.bg_mode = 'custom';
        currentTheme.bg_url = '/blob/' + d.cid;
        document.getElementById('pr-bg-url').value = currentTheme.bg_url;
        st.textContent = 'Pinned to vault! Wallpaper active across all apps.';
        applyTheme(currentTheme);
        persistThemeToNode(currentTheme);
      } catch (err) {
        st.textContent = 'Upload failed: ' + (err.message || err);
      }
    });

    document.getElementById('pr-bg-dim').addEventListener('input', e => {
      currentTheme.bg_dim = Number(e.target.value);
      document.getElementById('pr-dim-val').textContent = currentTheme.bg_dim + '%';
      applyTheme(currentTheme);
    });
    document.getElementById('pr-bg-blur').addEventListener('input', e => {
      currentTheme.bg_blur = Number(e.target.value);
      document.getElementById('pr-blur-val').textContent = currentTheme.bg_blur + 'px';
      applyTheme(currentTheme);
    });
    document.getElementById('pr-glass-alpha').addEventListener('input', e => {
      currentTheme.glass_alpha = Number(e.target.value);
      document.getElementById('pr-glass-val').textContent = currentTheme.glass_alpha + '%';
      applyTheme(currentTheme);
    });
    document.getElementById('pr-font-sel').addEventListener('change', e => {
      currentTheme.font = e.target.value;
      applyTheme(currentTheme);
      persistThemeToNode(currentTheme);
    });
    document.getElementById('pr-glow-chk').addEventListener('change', e => {
      currentTheme.glow = e.target.checked;
      applyTheme(currentTheme);
      persistThemeToNode(currentTheme);
    });
    document.getElementById('pr-scan-chk').addEventListener('change', e => {
      currentTheme.scanlines = e.target.checked;
      applyTheme(currentTheme);
      persistThemeToNode(currentTheme);
    });

    document.getElementById('pr-theme-save').addEventListener('click', async () => {
      applyTheme(currentTheme);
      await persistThemeToNode(currentTheme);
      const msg = document.getElementById('pr-theme-save-msg');
      msg.textContent = 'Saved! Active across every Pirate Radio app.';
      setTimeout(() => { msg.textContent = ''; }, 2600);
    });
    document.getElementById('pr-theme-reset').addEventListener('click', async () => {
      applyTheme(DEFAULT_THEME);
      syncDrawerInputs();
      await persistThemeToNode(currentTheme);
      const msg = document.getElementById('pr-theme-save-msg');
      msg.textContent = 'Theme reset to Midnight Citadel defaults.';
      setTimeout(() => { msg.textContent = ''; }, 2600);
    });

    syncDrawerInputs();
  }

  function syncDrawerInputs() {
    const grid = document.getElementById('pr-swatch-grid');
    if (grid) {
      grid.querySelectorAll('.pr-swatch').forEach(btn => {
        btn.classList.toggle('active', btn.getAttribute('data-preset') === currentTheme.preset);
      });
    }
    const mode = document.getElementById('pr-bg-mode');
    if (mode) mode.value = currentTheme.bg_mode || 'none';
    const pw = document.getElementById('pr-bg-preset-wrap');
    const cw = document.getElementById('pr-bg-custom-wrap');
    if (pw) pw.style.display = currentTheme.bg_mode === 'preset' ? 'block' : 'none';
    if (cw) cw.style.display = currentTheme.bg_mode === 'custom' ? 'flex' : 'none';
    const bp = document.getElementById('pr-bg-preset');
    if (bp) bp.value = currentTheme.bg_preset || 'aurora';
    const bu = document.getElementById('pr-bg-url');
    if (bu) bu.value = currentTheme.bg_url || '';
    const dim = document.getElementById('pr-bg-dim');
    if (dim) { dim.value = currentTheme.bg_dim; document.getElementById('pr-dim-val').textContent = currentTheme.bg_dim + '%'; }
    const blur = document.getElementById('pr-bg-blur');
    if (blur) { blur.value = currentTheme.bg_blur; document.getElementById('pr-blur-val').textContent = currentTheme.bg_blur + 'px'; }
    const glass = document.getElementById('pr-glass-alpha');
    if (glass) { glass.value = currentTheme.glass_alpha; document.getElementById('pr-glass-val').textContent = currentTheme.glass_alpha + '%'; }
    const f = document.getElementById('pr-font-sel');
    if (f) f.value = currentTheme.font || 'sans';
    const g = document.getElementById('pr-glow-chk');
    if (g) g.checked = !!currentTheme.glow;
    const s = document.getElementById('pr-scan-chk');
    if (s) s.checked = !!currentTheme.scanlines;
    const acc = document.getElementById('pr-accent-pick');
    if (acc && currentTheme.accent) acc.value = currentTheme.accent;
  }

  function openThemeDrawer() {
    syncDrawerInputs();
    document.getElementById('pr-drawer-backdrop').classList.add('open');
    document.getElementById('pr-theme-drawer').classList.add('open');
  }
  function closeThemeDrawer() {
    document.getElementById('pr-drawer-backdrop').classList.remove('open');
    document.getElementById('pr-theme-drawer').classList.remove('open');
  }

  // Expose tiny public helper for pages & cross-tab storage sync
  window.PirateShell = {
    openThemeStudio: openThemeDrawer,
    refreshBadge: refreshIdentityAndInboxBadge,
    safeBlobUrl: function (cidOrPath) {
      if (!cidOrPath || typeof cidOrPath !== 'string') return '';
      const s = cidOrPath.trim();
      if (/^\/blob\/[a-fA-F0-9]{64}$/.test(s)) return s;
      if (/^[a-fA-F0-9]{64}$/.test(s)) return '/blob/' + s;
      return '';
    },
    copyText: async function (text) {
      if (navigator.clipboard && window.isSecureContext) {
        try { await navigator.clipboard.writeText(text); return true; } catch (_) {}
      }
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        return ok;
      } catch (_) { return false; }
    }
  };

  window.addEventListener('storage', e => {
    if (e.key === STORAGE_KEY) {
      applyTheme(loadLocalTheme());
      syncDrawerInputs();
    }
  });

  // Apply theme attributes immediately to avoid dark/light flash before DOMContentLoaded
  applyTheme(currentTheme);

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountUnifiedShell);
  } else {
    mountUnifiedShell();
  }
})();
