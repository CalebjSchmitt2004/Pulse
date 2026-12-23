/* ═══════════════════════════════════════════════════════════════════
   Pulse — client behaviour
   Theme toggle · modal system · donut + line charts · fetch shim
   ═══════════════════════════════════════════════════════════════════ */
(function(){
  'use strict';

  /* ── Theme Toggle ───────────────────────────────────────────────── */
  var saved = 'dark';
  try { saved = localStorage.getItem('theme') || 'dark'; } catch(e) { /* private mode */ }
  document.documentElement.setAttribute('data-theme', saved);

  function initTheme(){
    var btn = document.getElementById('theme-toggle');
    if(!btn) return;
    btn.addEventListener('click', function(){
      var cur = document.documentElement.getAttribute('data-theme');
      var nxt = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', nxt);
      try { localStorage.setItem('theme', nxt); } catch(e) { /* ignore */ }
      if(window.redrawCharts) window.redrawCharts();
    });
  }

  /* ── CSRF + fetch shim ──────────────────────────────────────────────
     Every same-origin non-GET request gets the session CSRF token and the
     X-Requested-With marker, which is what tells the server to answer with
     JSON rather than a redirect. Static asset requests are left alone.   */
  var meta = document.querySelector('meta[name="csrf-token"]');
  var CSRF = meta ? meta.getAttribute('content') : '';

  var nativeFetch = window.fetch ? window.fetch.bind(window) : null;
  if(nativeFetch){
    window.fetch = function(input, init){
      init = init || {};
      var url = (typeof input === 'string') ? input : (input && input.url) || '';
      var isStatic = url.indexOf('/static/') === 0 || url.indexOf('/static/') > -1;
      if(!isStatic){
        var method = (init.method || 'GET').toUpperCase();
        var headers = new Headers(init.headers || (input && input.headers) || {});
        if(CSRF) headers.set('X-CSRF-Token', CSRF);
        if(method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS'){
          headers.set('X-Requested-With', 'XMLHttpRequest');
        }
        init.headers = headers;
        init.credentials = init.credentials || 'same-origin';
      }
      return nativeFetch(input, init);
    };
  }

  /* ── Modal System ───────────────────────────────────────────────── */
  var modalConfirmCallback = null;
  var lastFocused = null;

  function modalEl(){ return document.getElementById('appModal'); }

  function openModal(opts){
    opts = opts || {};
    var overlay = modalEl();
    if(!overlay) return;
    lastFocused = document.activeElement;
    var title = document.getElementById('modalTitle');
    var body = document.getElementById('modalBody');
    var btn = document.getElementById('modalConfirmBtn');
    if(title) title.textContent = opts.title || '';
    /* Only static markup is ever assigned here; callers add server data with
       createElement/textContent after the modal opens (defect B5). */
    if(body) body.innerHTML = opts.body || '';
    if(btn){
      btn.textContent = opts.confirmText || 'Confirm';
      btn.className = 'btn ' + (opts.confirmClass || 'btn-primary');
    }
    modalConfirmCallback = opts.onConfirm || null;
    overlay.style.display = 'flex';
    requestAnimationFrame(function(){ overlay.classList.add('active'); });
    var firstField = body ? body.querySelector('input, select, textarea, button') : null;
    if(firstField && firstField.focus) firstField.focus();
  }

  function closeModal(){
    var overlay = modalEl();
    if(!overlay) return;
    overlay.classList.remove('active');
    setTimeout(function(){
      if(!overlay.classList.contains('active')) overlay.style.display = 'none';
      modalConfirmCallback = null;
      if(lastFocused && lastFocused.focus) lastFocused.focus();
      lastFocused = null;
    }, 220);
  }

  function confirmModal(){
    if(typeof modalConfirmCallback === 'function') modalConfirmCallback();
    closeModal();
  }

  document.addEventListener('DOMContentLoaded', function(){
    initTheme();

    var confirmBtn = document.getElementById('modalConfirmBtn');
    if(confirmBtn) confirmBtn.addEventListener('click', confirmModal);

    var overlay = modalEl();
    if(overlay){
      overlay.addEventListener('click', function(e){
        if(e.target === overlay) closeModal();
      });
    }
    document.addEventListener('keydown', function(e){
      if(e.key === 'Escape' && overlay && overlay.classList.contains('active')) closeModal();
    });
  });

  /* ── Donut Chart ────────────────────────────────────────────────────
     A 0% subnet still draws a leading dot, matching the reference render. */
  function drawDonut(selector, percent, color){
    var el = document.querySelector(selector);
    if(!el) return;
    var size = 160, stroke = 10;
    var r = (size - stroke) / 2;
    var c = 2 * Math.PI * r;
    var clamped = Math.max(0, Math.min(100, Number(percent) || 0));
    var offset = c - (clamped / 100) * c;
    var pct = Math.round(clamped);
    el.innerHTML =
      '<svg width="'+size+'" height="'+size+'" viewBox="0 0 '+size+' '+size+'">'+
        '<circle class="donut-track" cx="'+size/2+'" cy="'+size/2+'" r="'+r+'" stroke-width="'+stroke+'"></circle>'+
        '<circle class="donut-fill" cx="'+size/2+'" cy="'+size/2+'" r="'+r+'" '+
        'stroke="'+color+'" stroke-dasharray="'+c+'" stroke-dashoffset="'+offset+'" stroke-width="'+stroke+'" '+
        'stroke-linecap="'+ (clamped === 0 ? 'round' : 'round') +'"></circle>'+
      '</svg>'+
      '<div class="donut-center">'+
        '<div class="pct">'+pct+'%</div>'+
        '<div class="lbl">Used</div>'+
      '</div>';
  }

  /* ── Line Chart ─────────────────────────────────────────────────── */
  function drawLineChart(canvasId, points, color){
    var canvas = document.getElementById(canvasId);
    if(!canvas) return;
    var parent = canvas.parentElement;
    var rect = parent.getBoundingClientRect();
    canvas.width = Math.max(rect.width || parent.clientWidth || 0, 300);
    canvas.height = 260;
    var ctx = canvas.getContext('2d');
    var w = canvas.width, h = canvas.height;
    var pad = 28;
    var css = getComputedStyle(document.documentElement);

    var data = [];
    for(var i=0;i<points.length;i++){
      var v = points[i];
      if(v !== null && v !== undefined && !isNaN(v)) data.push(Number(v));
    }

    if(data.length === 0){
      ctx.clearRect(0,0,w,h);
      ctx.fillStyle = (css.getPropertyValue('--text-secondary') || '#888').trim() || '#888';
      ctx.font = '13px sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('No data yet', w/2, h/2);
      return;
    }

    var max = Math.max.apply(null, data.concat([1]));
    var min = Math.min.apply(null, data.concat([0]));
    var range = max - min || 1;
    var chartW = w - pad*2;
    var chartH = h - pad*2;

    function getX(i){ return pad + (data.length > 1 ? (i / (data.length - 1)) * chartW : chartW/2); }
    function getY(v){ return pad + chartH - ((v - min) / range) * chartH; }

    ctx.clearRect(0,0,w,h);

    ctx.strokeStyle = (css.getPropertyValue('--border') || '#333').trim() || '#333';
    ctx.lineWidth = 1;
    ctx.beginPath();
    for(var g=0; g<=4; g++){
      var gy = pad + (chartH * (g/4));
      ctx.moveTo(pad, gy);
      ctx.lineTo(w-pad, gy);
    }
    ctx.stroke();

    ctx.fillStyle = color + '18';
    ctx.beginPath();
    ctx.moveTo(getX(0), h-pad);
    for(var j=0;j<data.length;j++) ctx.lineTo(getX(j), getY(data[j]));
    ctx.lineTo(getX(data.length-1), h-pad);
    ctx.closePath();
    ctx.fill();

    ctx.strokeStyle = color;
    ctx.lineWidth = 2.5;
    ctx.lineJoin = 'round';
    ctx.beginPath();
    for(var k=0;k<data.length;k++){
      if(k===0) ctx.moveTo(getX(k), getY(data[k]));
      else ctx.lineTo(getX(k), getY(data[k]));
    }
    ctx.stroke();

    var last = data.length - 1;
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(getX(last), getY(data[last]), 4, 0, Math.PI*2);
    ctx.fill();
  }

  /* ── Monitor Form Type Toggle ────────────────────────────────────── */
  function setupMonitorForm(){
    var sel = document.querySelector('select[name="monitor_type"]');
    if(!sel) return;
    function toggle(){
      var t = sel.value;
      document.querySelectorAll('.type-field').forEach(function(el){ el.style.display='none'; });
      document.querySelectorAll('.type-field.type-'+t).forEach(function(el){ el.style.display='block'; });
    }
    sel.addEventListener('change', toggle);
    toggle();
  }
  document.addEventListener('DOMContentLoaded', setupMonitorForm);

  /* ── HTML escaping helper (single copy for the whole app) ────────── */
  function escapeHtml(text){
    if(text === null || text === undefined) return '';
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  window.Pulse = { escapeHtml: escapeHtml };
  window.openModal = openModal;
  window.closeModal = closeModal;
  window.drawDonut = drawDonut;
  window.drawLineChart = drawLineChart;
  window.escapeHtml = escapeHtml;   /* kept for compatibility with old pages */
})();
