/* DnsServerRust static site behaviour. No inline code, no external requests. */
(function () {
  'use strict';

  var THEME_KEY = 'tdns.theme';
  var THEMES = ['system', 'light', 'dark', 'amber'];

  function readTheme() {
    try {
      var v = localStorage.getItem(THEME_KEY);
      return THEMES.indexOf(v) >= 0 ? v : 'system';
    } catch (e) {
      return 'system';
    }
  }

  function resolvedTheme(theme) {
    if (theme !== 'system') return theme;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }

  function applyTheme(theme) {
    var resolved = resolvedTheme(theme);
    var root = document.documentElement;
    root.classList.toggle('light', resolved === 'light');
    root.classList.toggle('amber', resolved === 'amber');
    root.setAttribute('data-theme', resolved);
    try { localStorage.setItem(THEME_KEY, theme); } catch (e) { /* ignore */ }

    document.querySelectorAll('[data-theme-set]').forEach(function (button) {
      button.setAttribute('aria-pressed', button.getAttribute('data-theme-set') === theme ? 'true' : 'false');
    });

    // The hero console preview shows the matching real console screenshot.
    var shots = document.querySelectorAll('.console-shot img[data-shot="dashboard"]');
    shots.forEach(function (img) {
      img.classList.toggle('is-active', img.getAttribute('data-theme') === resolved);
    });
  }

  document.querySelectorAll('[data-theme-set]').forEach(function (button) {
    button.addEventListener('click', function () {
      applyTheme(button.getAttribute('data-theme-set'));
    });
  });

  applyTheme(readTheme());
  if (window.matchMedia) {
    var mq = window.matchMedia('(prefers-color-scheme: light)');
    var onChange = function () { if (readTheme() === 'system') applyTheme('system'); };
    if (mq.addEventListener) mq.addEventListener('change', onChange);
  }

  // Mobile navigation.
  var navToggle = document.querySelector('.nav-toggle');
  var siteNav = document.getElementById('site-nav');
  if (navToggle && siteNav) {
    navToggle.addEventListener('click', function () {
      var open = siteNav.classList.toggle('is-open');
      navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }

  // Install tabs.
  document.querySelectorAll('[data-tab-group]').forEach(function (group) {
    var buttons = Array.prototype.slice.call(group.querySelectorAll('[role="tab"]'));
    function select(id) {
      buttons.forEach(function (b) {
        var on = b.getAttribute('aria-controls') === id;
        b.setAttribute('aria-selected', on ? 'true' : 'false');
        b.setAttribute('tabindex', on ? '0' : '-1');
      });
      group.querySelectorAll('[role="tabpanel"]').forEach(function (panel) {
        panel.hidden = panel.id !== id;
      });
    }
    buttons.forEach(function (b, i) {
      b.addEventListener('click', function () { select(b.getAttribute('aria-controls')); });
      b.addEventListener('keydown', function (event) {
        var next = null;
        if (event.key === 'ArrowRight') next = buttons[(i + 1) % buttons.length];
        else if (event.key === 'ArrowLeft') next = buttons[(i - 1 + buttons.length) % buttons.length];
        else if (event.key === 'Home') next = buttons[0];
        else if (event.key === 'End') next = buttons[buttons.length - 1];
        if (next) {
          event.preventDefault();
          next.focus();
          select(next.getAttribute('aria-controls'));
        }
      });
    });
  });

  // Copy buttons.
  document.querySelectorAll('[data-copy]').forEach(function (button) {
    button.addEventListener('click', function () {
      var sel = button.getAttribute('data-copy');
      var target = sel ? document.querySelector(sel) : button.closest('.copy-row') && button.closest('.copy-row').querySelector('pre code');
      if (!target) return;
      var text = target.textContent || '';
      var done = function () {
        var old = button.textContent;
        button.textContent = 'Copied';
        window.setTimeout(function () { button.textContent = old; }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () { /* ignore */ });
      } else {
        var area = document.createElement('textarea');
        area.value = text;
        document.body.appendChild(area);
        area.select();
        try { document.execCommand('copy'); done(); } catch (e) { /* ignore */ }
        document.body.removeChild(area);
      }
    });
  });

  // Config reference (configuration page only).
  var configRoot = document.getElementById('config-reference');
  if (configRoot && window.TDNS_CONFIG) {
    var entries = window.TDNS_CONFIG;
    var list = configRoot.querySelector('.config-list');
    var search = configRoot.querySelector('#config-search');
    var sectionSelect = configRoot.querySelector('#config-section');
    var count = configRoot.querySelector('.config-count');
    var empty = configRoot.querySelector('.config-empty');
    var sections = [];
    entries.forEach(function (e) {
      if (sections.indexOf(e.section) < 0) sections.push(e.section);
    });
    sections.sort();
    sections.forEach(function (s) {
      var opt = document.createElement('option');
      opt.value = s;
      opt.textContent = s;
      sectionSelect.appendChild(opt);
    });

    entries.forEach(function (entry) {
      var item = document.createElement('div');
      item.className = 'config-item';
      item.setAttribute('data-section', entry.section);
      item.setAttribute('data-search', (entry.key + ' ' + entry.section + ' ' + entry.doc).toLowerCase());

      var head = document.createElement('div');
      head.className = 'config-item-head';
      var key = document.createElement('code');
      key.textContent = entry.key;
      var right = document.createElement('span');
      var sec = document.createElement('span');
      sec.className = 'cfg-section';
      sec.textContent = '[' + entry.section + ']';
      right.appendChild(sec);
      if (entry.default !== undefined && entry.default !== null && entry.default !== '') {
        var def = document.createElement('span');
        def.className = 'cfg-default';
        def.textContent = '  default: ' + entry.default;
        right.appendChild(def);
      }
      head.appendChild(key);
      head.appendChild(right);

      var doc = document.createElement('p');
      doc.textContent = entry.doc;

      item.appendChild(head);
      item.appendChild(doc);
      list.appendChild(item);
    });

    var items = Array.prototype.slice.call(list.children);
    function applyFilter() {
      var q = (search.value || '').trim().toLowerCase();
      var sec = sectionSelect.value;
      var shown = 0;
      items.forEach(function (item) {
        var okSection = !sec || item.getAttribute('data-section') === sec;
        var okQuery = !q || item.getAttribute('data-search').indexOf(q) >= 0;
        var ok = okSection && okQuery;
        item.hidden = !ok;
        if (ok) shown += 1;
      });
      count.textContent = shown + ' of ' + entries.length + ' options';
      empty.hidden = shown !== 0;
    }
    search.addEventListener('input', applyFilter);
    sectionSelect.addEventListener('change', applyFilter);
    applyFilter();
  }
})();
