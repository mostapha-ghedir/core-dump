/* ═══════════════════════════════════════════════════
   dodo Security — theme.js
   زر تغيير الثيم — Theme Toggle Logic
   يعمل مع جميع الصفحات
═══════════════════════════════════════════════════ */

(function () {
  const STORAGE_KEY = 'dodo-theme';
  const DARK_HREF   = '/static/theme-dark.css';
  const PRO_HREF    = '/static/theme-pro.css';

  // ── Helper: get current theme from localStorage (default: dark) ──
  function getSavedTheme() {
    return localStorage.getItem(STORAGE_KEY) || 'dark';
  }

  // ── Apply theme by swapping the <link id="theme-link"> href ──
  function applyTheme(theme) {
    const link = document.getElementById('theme-link');
    if (!link) return;

    if (theme === 'pro') {
      link.href = PRO_HREF;
      document.documentElement.setAttribute('data-theme', 'pro');
    } else {
      link.href = DARK_HREF;
      document.documentElement.setAttribute('data-theme', 'dark');
    }

    updateButton(theme);
    localStorage.setItem(STORAGE_KEY, theme);

    // ── أخبر مشهد Three.js بالتغيير ──
    // نُطلق custom event أولاً (يلتقطه كود الـ RAM مباشرة)
    window.dispatchEvent(new CustomEvent('dodo-theme-change'));
    // كحل احتياطي: نستدعي rebuildRAM إن وُجدت
    if (typeof window.rebuildRAM === 'function') {
      // تأخير بسيط لضمان تحميل الـ CSS الجديد أولاً
      setTimeout(window.rebuildRAM, 80);
    }
  }

  // ── Update button label & icon ──
  function updateButton(theme) {
    const btn   = document.getElementById('theme-toggle-btn');
    const label = document.getElementById('theme-toggle-label');
    const icon  = document.getElementById('theme-toggle-icon');
    if (!btn) return;

    if (theme === 'pro') {
      if (label) label.textContent = 'Dark Mode';
      if (icon)  icon.className    = 'fa-solid fa-terminal';
    } else {
      if (label) label.textContent = 'Pro Mode';
      if (icon)  icon.className    = 'fa-solid fa-briefcase';
    }
  }

  // ── Toggle handler ──
  function toggleTheme() {
    const current = getSavedTheme();
    applyTheme(current === 'dark' ? 'pro' : 'dark');
  }

  // ── Inject the toggle button into the DOM ──
  function injectButton() {
    if (document.getElementById('theme-toggle-btn')) return; // already injected

    const btn = document.createElement('button');
    btn.id = 'theme-toggle-btn';
    btn.setAttribute('aria-label', 'Toggle theme');
    btn.innerHTML = `
      <span class="toggle-dot"></span>
      <i id="theme-toggle-icon" class="fa-solid fa-briefcase"></i>
      <span id="theme-toggle-label">Pro Mode</span>
    `;
    btn.addEventListener('click', toggleTheme);
    document.body.appendChild(btn);
  }

  // ── Init on DOMContentLoaded ──
  document.addEventListener('DOMContentLoaded', function () {
    injectButton();
    applyTheme(getSavedTheme());
  });

  // ── If DOM already loaded (e.g. script at bottom) ──
  if (document.readyState !== 'loading') {
    injectButton();
    applyTheme(getSavedTheme());
  }
})();