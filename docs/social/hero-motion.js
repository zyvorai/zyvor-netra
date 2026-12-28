// Motion layer for netra-hero-dark.html. Does nothing unless the page is opened with ?t=<0..1>,
// the position in a seamless loop, so the still JPG renders as before. Used by build-hero-gif.sh.
(function () {
  var q = new URLSearchParams(location.search).get('t');
  if (q === null) return;
  var t = parseFloat(q), TAU = Math.PI * 2, NS = 'http://www.w3.org/2000/svg';
  function wave(n, p) { return Math.sin(TAU * (n * t + (p || 0))); }
  function up(n, p) { return 0.5 + 0.5 * wave(n, p); }
  function frac(x) { return x - Math.floor(x); }
  function $(s) { return document.querySelector(s); }
  function all(s) { return Array.prototype.slice.call(document.querySelectorAll(s)); }
  function el(n, a, p, before) { var e = document.createElementNS(NS, n); for (var k in a) e.setAttribute(k, a[k]); p.insertBefore(e, before || null); return e; }

  // Code rain: each column falls once per loop.
  var sd = 9; function r() { sd = (sd * 1103515245 + 12345) & 0x7fffffff; return sd / 0x7fffffff; }
  var pool = all('#rain .col span').map(function (s) { return s.textContent; });
  all('#rain .col').forEach(function (col) {
    var tail = 16 + Math.floor(r() * 24), period = 38 + tail, head = frac(r() + t) * period, depth = 0.55 + r() * 0.45;
    Array.prototype.forEach.call(col.children, function (s, i) {
      var d = Math.floor(head) - i; if (d < 0) d += period;
      s.className = ''; s.style.opacity = ''; s.style.textShadow = '';
      if (d === 0) { s.className = 'h'; s.style.color = ''; s.style.opacity = depth.toFixed(2); }
      else if (d < tail) { var m = i / 38; s.style.color = 'rgba(' + Math.round(48 + 52 * m) + ',' + Math.round(209 + m) + ',' + Math.round(88 + 167 * m) + ',' + ((1 - d / tail) * 0.95 * depth).toFixed(2) + ')'; }
      else s.style.color = 'rgba(48,209,88,0.09)';
      if (d < 2) s.textContent = pool[Math.floor(frac(Math.sin(i * 91.7 + col.offsetLeft + Math.floor(t * 12)) * 4375.5) * pool.length)];
    });
  });
  all('#hexcol span').forEach(function (s, i) { s.style.opacity = (0.45 + 0.55 * up(2, -i / 18)).toFixed(2); });

  // Text: light sweeping across, stats rising in turn.
  function sweep(e, base, hi, n, p) {
    if (!e) return;
    var x = frac(n * t + p) * 160 - 30;
    e.style.background = 'linear-gradient(105deg,' + base + ' ' + (x - 14) + '%,' + hi + ' ' + x + '%,' + base + ' ' + (x + 14) + '%)';
    e.style.webkitBackgroundClip = 'text'; e.style.backgroundClip = 'text'; e.style.webkitTextFillColor = 'transparent'; e.style.color = 'transparent';
  }
  var word = $('.word');
  sweep(word, '#e4f1ff', '#4fb4ff', 1, 0);
  word.style.display = 'inline-block'; word.style.filter = 'drop-shadow(0 0 ' + (6 + 14 * up(1)) + 'px rgba(41,151,255,.55))';
  word.insertAdjacentHTML('afterend', '<div></div>');
  sweep($('.tag em'), '#2997ff', '#d8f2ff', 1, 0.5);
  sweep($('.lede'), '#aeb3bd', '#ffffff', 1, 0.25);
  sweep($('.brand b'), '#d9d9de', '#64d2ff', 2, 0);
  var img = $('.brand img'); if (img) img.style.transform = 'scale(' + (1 + 0.12 * up(2)) + ')';
  all('.stat').forEach(function (s, i) {
    var k = Math.pow(up(1, -i * 0.18), 3);
    s.style.transform = 'translateY(' + (-7 * k) + 'px)';
    s.querySelector('b').style.textShadow = '0 0 ' + (22 * k) + 'px rgba(100,210,255,.95)';
  });
  all('.pill span').forEach(function (p, i) { p.style.boxShadow = '0 0 ' + (8 + 30 * up(2, i * 0.5)) + 'px rgba(0,113,227,.8)'; p.style.transform = 'translateY(' + (2.5 * wave(1, i * 0.5)) + 'px)'; });

  // Dedication and kasavu border.
  var ded = $('.ded');
  ded.style.boxShadow = '0 0 ' + (14 + 34 * up(1)) + 'px rgba(212,167,58,' + (0.2 + 0.35 * up(1)) + ')';
  sweep($('.ded .en'), '#f6e7b4', '#ffffff', 1, 0.1);
  sweep($('.ded .ml'), '#f0c95c', '#fffbe8', 1, 0.6);
  var ks = $('.kasavu'); ks.style.backgroundPosition = (96 * t) + 'px 0';
  var glint = document.createElement('div');
  glint.style.cssText = 'position:absolute;bottom:0;height:17px;width:180px;z-index:8;left:' + (frac(t) * 1380 - 180) + 'px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.85),transparent);mix-blend-mode:overlay';
  document.body.appendChild(glint);

  // Eye: blink, gaze, turning rings, packets arriving on each hook.
  var eye = $('#eye'), glow = eye.querySelector('ellipse[fill="url(#glow)"]');
  var lid = el('g', {}, eye);
  var move = [], n = glow.nextElementSibling;
  while (n && n !== lid) { if (!(n.tagName === 'circle' && +n.getAttribute('cx') < 100)) move.push(n); n = n.nextElementSibling; }
  move.forEach(function (m) { lid.appendChild(m); });
  var b = Math.max(0, 1 - Math.abs(t - 0.72) / 0.06), sy = 1 - 0.9 * b * b * (3 - 2 * b);
  lid.setAttribute('transform', 'translate(0,' + (214 * (1 - sy)) + ') scale(1,' + sy + ')');
  glow.setAttribute('opacity', (0.65 + 0.35 * up(2)).toFixed(2));
  var gaze = 'translate(' + (7 * wave(1)) + ',' + (2.5 * wave(2)) + ')';
  $('#fibres').setAttribute('transform', gaze + ' rotate(' + (360 * t / 7) + ',335,214)');
  all('#eye circle[cx="335"], #eye circle[cx="312"], #eye circle[cx="360"], #eye ellipse[cx="312"]').forEach(function (c) {
    var own = c.getAttribute('transform') || ''; c.setAttribute('transform', gaze + ' ' + own);
  });
  var tp = $('#eye textPath'); if (tp) tp.parentNode.setAttribute('transform', 'rotate(' + (90 * t) + ',335,214)');
  var dash = $('#eye circle[stroke-dasharray="2 5"]'); if (dash) dash.setAttribute('stroke-dashoffset', -28 * t);
  [[0, 318, 200], [0, 292, 170]].forEach(function (o, i) {
    el('ellipse', { cx: 335, cy: 214, rx: o[1], ry: o[2] * 0.82, fill: 'none', stroke: '#2997ff', 'stroke-opacity': 0.22, 'stroke-width': 1, 'stroke-dasharray': '3 9', 'stroke-dashoffset': (i ? 1 : -1) * 48 * t }, eye, glow);
    var a = TAU * ((i ? -t : t) + i * 0.4);
    el('circle', { cx: 335 + Math.cos(a) * o[1], cy: 214 + Math.sin(a) * o[2] * 0.82, r: 3.4, fill: '#9ef0ff' }, eye);
  });
  [[330, 40, 330, 110], [330, 400, 330, 318], [150, 94, 215, 150], [510, 94, 450, 148], [140, 350, 210, 290], [520, 348, 455, 282]].forEach(function (h, i) {
    for (var j = 0; j < 2; j++) {
      var p = frac(2 * t + j / 2 + i / 6);
      for (var k = 0; k < 4; k++) {
        var u = p - k * 0.06; if (u < 0) continue;
        el('circle', { cx: h[0] + (h[2] - h[0]) * u, cy: h[1] + (h[3] - h[1]) * u, r: 4 - k * 0.8, fill: k ? '#2997ff' : '#ffffff', opacity: 1 - k * 0.24 }, eye);
      }
    }
    el('circle', { cx: h[0], cy: h[1], r: 4 + 12 * frac(2 * t + i / 6), fill: 'none', stroke: '#64d2ff', 'stroke-opacity': 1 - frac(2 * t + i / 6) }, eye);
  });
  all('#eye text.lbl').forEach(function (l, i) { l.setAttribute('opacity', (0.55 + 0.45 * up(2, i / 6)).toFixed(2)); });
  all('#eye circle[cx="96"]').forEach(function (c, i) { if (!i) c.setAttribute('r', 15 + 3 * up(2)); });
  el('circle', { cx: 96, cy: 232, r: 15 + 22 * frac(2 * t), fill: 'none', stroke: '#d7263d', 'stroke-width': 1.5, 'stroke-opacity': 1 - frac(2 * t) }, eye);

  // Backwater: boat, water, sun, palms, stars, fireflies.
  var boat = $('#boat');
  boat.setAttribute('transform', 'translate(' + (575 + 14 * wave(1)) + ',0) scale(.9)');
  $('#boatBody').setAttribute('transform', 'translate(0,' + (2.5 * wave(2)) + ') rotate(' + (1.2 * wave(2, 0.25)) + ',0,112)');
  all('#shimmer line').forEach(function (l, i) { l.setAttribute('transform', 'translate(' + (11 * wave(2, i * 0.13)) + ',0)'); l.setAttribute('opacity', (0.45 + 0.55 * up(3, i * 0.21)).toFixed(2)); });
  var sun = $('#scene circle[fill="url(#sun)"]'); sun.setAttribute('r', 50 + 2.5 * wave(1)); sun.setAttribute('cy', 122 + 5 * wave(1, 0.25));
  $('#scene ellipse').setAttribute('opacity', (0.75 + 0.25 * up(1)).toFixed(2));
  ['#farpalms', '#palms'].forEach(function (id) {
    var g = $(id), kids = Array.prototype.slice.call(g.children);
    for (var p = 0; p * 18 < kids.length; p++) {
      var base = kids[p * 18].getAttribute('d').match(/^M([\d.-]+),([\d.-]+)/), w = el('g', {}, g);
      kids.slice(p * 18, p * 18 + 18).forEach(function (k) { w.appendChild(k); });
      w.setAttribute('transform', 'rotate(' + (2.6 * wave(1, p * 0.17)) + ',' + base[1] + ',' + base[2] + ')');
    }
  });
  all('#stars circle').forEach(function (s, i) { s.setAttribute('opacity', (0.1 + 0.75 * up(1 + i % 3, i * 0.37)).toFixed(2)); });
  all('#fireflies circle').forEach(function (f, i) { f.setAttribute('transform', 'translate(' + (9 * wave(1, i * 0.29)) + ',' + (7 * wave(2, i * 0.41)) + ')'); f.setAttribute('opacity', (0.2 + 0.8 * up(2, i * 0.17)).toFixed(2)); });
})();
