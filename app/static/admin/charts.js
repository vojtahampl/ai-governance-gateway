/* ============================================================
   AI Governance Gateway — Lightweight SVG Charts
   No external dependencies. All charts use inline SVG.
   ============================================================ */
window.GW = window.GW || {};
window.GW.charts = (() => {
  'use strict';

  const PALETTE = [
    '#d4543c',  // rose
    '#c9952a',  // amber
    '#3b7dd8',  // blue
    '#2da862',  // green
    '#8b5cf6',  // violet
    '#14b8a6',  // teal
    '#ec4899',  // pink
  ];

  /* ── helpers ────────────────────────────────────────────── */

  function svg(tag, attrs, children) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, v));
    if (typeof children === 'string') el.textContent = children;
    else if (Array.isArray(children)) children.forEach(c => { if (c) el.appendChild(c); });
    return el;
  }

  function div(cls, html) {
    const el = document.createElement('div');
    el.className = cls;
    if (html) el.innerHTML = html;
    return el;
  }

  function clamp(v, min, max) { return Math.max(min, Math.min(max, v)); }

  function niceMax(max) {
    if (max <= 0) return 1;
    const mag = Math.pow(10, Math.floor(Math.log10(max)));
    const norm = max / mag;
    if (norm <= 1.2) return 1.2 * mag;
    if (norm <= 2) return 2 * mag;
    if (norm <= 5) return 5 * mag;
    return 10 * mag;
  }

  function formatCompact(n) {
    if (n >= 1e9) return (n / 1e9).toFixed(1) + 'B';
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e3) return (n / 1e3).toFixed(1) + 'K';
    return String(Math.round(n));
  }

  const FALLBACKS = {
    '--border': '#e5e7eb',
    '--text-3': '#888888',
    '--text-faint': '#cccccc',
    '--text': '#222222',
    '--bg-elev': '#ffffff',
    '--bg-inset': '#f3f4f6',
  };

  function getStyle(prop) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(prop).trim();
    // SVG doesn't support oklch — return hex fallback if value starts with oklch
    if (!v || v.startsWith('oklch')) return FALLBACKS[prop] || '#888888';
    return v;
  }

  /* ── tooltip singleton ─────────────────────────────────── */

  let _tooltip = null;
  function getTooltip() {
    if (!_tooltip) {
      _tooltip = div('chart-tooltip');
      _tooltip.style.display = 'none';
      document.body.appendChild(_tooltip);
    }
    return _tooltip;
  }

  function showTooltip(x, y, html) {
    const tt = getTooltip();
    tt.innerHTML = html;
    tt.style.display = '';
    const r = tt.getBoundingClientRect();
    tt.style.left = clamp(x + 12, 0, window.innerWidth - r.width - 8) + 'px';
    tt.style.top = clamp(y - r.height - 8, 4, window.innerHeight - 8) + 'px';
  }

  function hideTooltip() {
    const tt = getTooltip();
    tt.style.display = 'none';
  }

  /* ── AreaChart ──────────────────────────────────────────── */

  function area(container, opts) {
    const {
      data = [],          // [{label, value}]
      color = PALETTE[0],
      height = 200,
      formatValue = formatCompact,
      formatLabel = (l) => l,
      yLines = 4,
    } = opts;

    container.innerHTML = '';
    if (!data.length) return;

    const W = 600, H = height;
    const pad = { t: 10, r: 10, b: 28, l: 52 };
    const cw = W - pad.l - pad.r;
    const ch = H - pad.t - pad.b;

    const maxVal = niceMax(Math.max(...data.map(d => d.value), 0));
    const xStep = data.length > 1 ? cw / (data.length - 1) : cw;

    function px(i) { return pad.l + i * xStep; }
    function py(v) { return pad.t + ch - (v / maxVal) * ch; }

    // For single data point, create a horizontal line across the chart
    let linePath, areaPath;
    if (data.length === 1) {
      const y = py(data[0].value);
      linePath = `M${pad.l},${y}L${W - pad.r},${y}`;
      areaPath = `${linePath}L${W - pad.r},${pad.t + ch}L${pad.l},${pad.t + ch}Z`;
    } else {
      const pts = data.map((d, i) => `${px(i)},${py(d.value)}`);
      linePath = `M${pts.join('L')}`;
      areaPath = `${linePath}L${px(data.length - 1)},${pad.t + ch}L${pad.l},${pad.t + ch}Z`;
    }

    const gradId = 'ag-' + Math.random().toString(36).slice(2, 8);

    const children = [
      // gradient
      svg('defs', {}, [
        svg('linearGradient', { id: gradId, x1: '0', y1: '0', x2: '0', y2: '1' }, [
          svg('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': '0.25' }),
          svg('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': '0.02' }),
        ]),
      ]),
    ];

    // Y grid lines + labels
    for (let i = 0; i <= yLines; i++) {
      const v = (maxVal / yLines) * i;
      const y = py(v);
      children.push(svg('line', { x1: pad.l, y1: y, x2: W - pad.r, y2: y, stroke: getStyle('--border') || '#e5e7eb', 'stroke-width': '1' }));
      children.push(svg('text', { x: pad.l - 6, y: y + 4, 'text-anchor': 'end', fill: getStyle('--text-3') || '#888', 'font-size': '10', 'font-family': "'Geist Mono', monospace" }, formatValue(v)));
    }

    // X labels (show ~6-8 labels max)
    const labelStep = Math.max(1, Math.floor(data.length / 7));
    data.forEach((d, i) => {
      if (i % labelStep === 0 || i === data.length - 1) {
        children.push(svg('text', { x: px(i), y: H - 4, 'text-anchor': 'middle', fill: getStyle('--text-3') || '#888', 'font-size': '10', 'font-family': "'Geist Mono', monospace" }, formatLabel(d.label)));
      }
    });

    // Area + line
    children.push(svg('path', { d: areaPath, fill: `url(#${gradId})` }));
    children.push(svg('path', { d: linePath, fill: 'none', stroke: color, 'stroke-width': '2', 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));

    // Crosshair line (hidden, updated on hover)
    const crosshair = svg('line', { x1: 0, y1: pad.t, x2: 0, y2: pad.t + ch, stroke: getStyle('--text-faint') || '#ccc', 'stroke-width': '1', 'stroke-dasharray': '3,3', opacity: '0' });
    children.push(crosshair);

    // Hover dot
    const dot = svg('circle', { cx: 0, cy: 0, r: '4', fill: color, stroke: getStyle('--bg-elev') || '#fff', 'stroke-width': '2', opacity: '0' });
    children.push(dot);

    // Invisible hover zone
    const hoverRect = svg('rect', { x: pad.l, y: pad.t, width: cw, height: ch, fill: 'transparent', style: 'cursor:crosshair' });
    children.push(hoverRect);

    const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'xMidYMid meet', style: 'width:100%;height:auto;display:block' }, children);

    hoverRect.addEventListener('mousemove', (e) => {
      const rect = root.getBoundingClientRect();
      const mx = ((e.clientX - rect.left) / rect.width) * W;
      const idx = clamp(Math.round((mx - pad.l) / xStep), 0, data.length - 1);
      const x = px(idx), y = py(data[idx].value);

      crosshair.setAttribute('x1', x);
      crosshair.setAttribute('x2', x);
      crosshair.setAttribute('opacity', '1');
      dot.setAttribute('cx', x);
      dot.setAttribute('cy', y);
      dot.setAttribute('opacity', '1');

      showTooltip(e.clientX, e.clientY,
        `<div class="chart-tooltip-label">${formatLabel(data[idx].label)}</div>` +
        `<div class="chart-tooltip-value">${formatValue(data[idx].value)}</div>`
      );
    });

    hoverRect.addEventListener('mouseleave', () => {
      crosshair.setAttribute('opacity', '0');
      dot.setAttribute('opacity', '0');
      hideTooltip();
    });

    container.appendChild(root);
  }

  /* ── Sparkline ─────────────────────────────────────────── */

  function sparkline(container, data, opts = {}) {
    const { width = 80, height = 24, color = PALETTE[0] } = opts;
    container.innerHTML = '';
    if (!data || data.length < 2) return;

    const max = Math.max(...data, 0) || 1;
    const min = Math.min(...data, 0);
    const range = max - min || 1;
    const W = width, H = height;
    const step = W / (data.length - 1);

    const pts = data.map((v, i) => `${(i * step).toFixed(1)},${(H - ((v - min) / range) * (H - 2) - 1).toFixed(1)}`);
    const linePath = `M${pts.join('L')}`;
    const areaPath = `${linePath}L${W},${H}L0,${H}Z`;

    const gradId = 'sp-' + Math.random().toString(36).slice(2, 8);

    const root = svg('svg', { width: W, height: H, viewBox: `0 0 ${W} ${H}` }, [
      svg('defs', {}, [
        svg('linearGradient', { id: gradId, x1: '0', y1: '0', x2: '0', y2: '1' }, [
          svg('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': '0.3' }),
          svg('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': '0' }),
        ]),
      ]),
      svg('path', { d: areaPath, fill: `url(#${gradId})` }),
      svg('path', { d: linePath, fill: 'none', stroke: color, 'stroke-width': '1.5', 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }),
    ]);

    container.appendChild(root);
  }

  /* ── Donut ─────────────────────────────────────────────── */

  function donut(container, opts) {
    const {
      segments = [],   // [{label, value, color?}]
      size = 160,
      thickness = 24,
      centerLabel = '',
      centerSub = '',
    } = opts;

    container.innerHTML = '';
    if (!segments.length) return;

    const total = segments.reduce((s, d) => s + d.value, 0);
    if (total === 0) return;

    const cx = size / 2, cy = size / 2;
    const r = (size - thickness) / 2;
    const circ = 2 * Math.PI * r;

    const children = [];
    let offset = 0;

    segments.forEach((seg, i) => {
      const pct = seg.value / total;
      const dashLen = pct * circ;
      const gap = circ - dashLen;
      const color = seg.color || PALETTE[i % PALETTE.length];

      children.push(svg('circle', {
        cx, cy, r,
        fill: 'none',
        stroke: color,
        'stroke-width': thickness,
        'stroke-dasharray': `${dashLen} ${gap}`,
        'stroke-dashoffset': -offset,
        'stroke-linecap': 'butt',
        transform: `rotate(-90 ${cx} ${cy})`,
      }));

      offset += dashLen;
    });

    // Center text
    if (centerLabel) {
      children.push(svg('text', { x: cx, y: cy - 4, 'text-anchor': 'middle', 'font-size': '18', 'font-weight': '650', 'font-family': "'Geist Mono', monospace", fill: getStyle('--text') || '#222' }, centerLabel));
    }
    if (centerSub) {
      children.push(svg('text', { x: cx, y: cy + 14, 'text-anchor': 'middle', 'font-size': '10', fill: getStyle('--text-3') || '#888' }, centerSub));
    }

    const root = svg('svg', { width: size, height: size, viewBox: `0 0 ${size} ${size}` }, children);
    container.appendChild(root);

    // Legend
    const legend = div('flex flex-col gap-1 mt-2');
    segments.forEach((seg, i) => {
      const pct = ((seg.value / total) * 100).toFixed(1);
      const color = seg.color || PALETTE[i % PALETTE.length];
      const row = div('flex items-center gap-2');
      row.innerHTML = `<span style="width:8px;height:8px;border-radius:50%;background:${color};flex-shrink:0"></span>` +
        `<span style="font-size:0.72rem;color:var(--text-2);flex:1">${seg.label}</span>` +
        `<span class="mono" style="font-size:0.72rem;color:var(--text)">${pct}%</span>`;
      legend.appendChild(row);
    });
    container.appendChild(legend);
  }

  /* ── BarRow (horizontal ranked bars) ───────────────────── */

  function barRow(container, opts) {
    const {
      items = [],   // [{label, value, sublabel?}]
      formatValue = formatCompact,
      maxValue = null,
    } = opts;

    container.innerHTML = '';
    if (!items.length) return;

    const mx = maxValue || Math.max(...items.map(d => d.value), 1);

    items.forEach((item, i) => {
      const pct = (item.value / mx) * 100;
      const color = item.color || PALETTE[i % PALETTE.length];

      const row = div('flex items-center gap-3 mb-2');
      row.style.fontSize = '0.78rem';

      const labelDiv = div('', '');
      labelDiv.style.width = '120px';
      labelDiv.style.flexShrink = '0';
      labelDiv.style.whiteSpace = 'nowrap';
      labelDiv.style.overflow = 'hidden';
      labelDiv.style.textOverflow = 'ellipsis';
      labelDiv.innerHTML = `<span style="color:var(--text)">${item.label}</span>`;
      if (item.sublabel) labelDiv.innerHTML += `<br><span style="font-size:0.65rem;color:var(--text-3)">${item.sublabel}</span>`;

      const barWrap = div('', '');
      barWrap.style.flex = '1';
      barWrap.style.height = '8px';
      barWrap.style.background = 'var(--bg-inset)';
      barWrap.style.borderRadius = '4px';
      barWrap.style.overflow = 'hidden';

      const barFill = div('', '');
      barFill.style.height = '100%';
      barFill.style.width = pct + '%';
      barFill.style.background = color;
      barFill.style.borderRadius = '4px';
      barFill.style.transition = 'width 0.4s cubic-bezier(0.22,0.68,0,1)';
      barWrap.appendChild(barFill);

      const valDiv = div('mono', formatValue(item.value));
      valDiv.style.width = '60px';
      valDiv.style.textAlign = 'right';
      valDiv.style.flexShrink = '0';
      valDiv.style.color = 'var(--text)';

      row.appendChild(labelDiv);
      row.appendChild(barWrap);
      row.appendChild(valDiv);
      container.appendChild(row);
    });
  }

  /* ── LatencyBars ───────────────────────────────────────── */

  function latencyBars(container, opts) {
    const {
      p50 = 0, p90 = 0, p95 = 0, p99 = 0,
      maxMs = null,
    } = opts;

    container.innerHTML = '';

    const percentiles = [
      { label: 'p50', value: p50 },
      { label: 'p90', value: p90 },
      { label: 'p95', value: p95 },
      { label: 'p99', value: p99 },
    ];

    const mx = maxMs || Math.max(p99, 1);

    percentiles.forEach(p => {
      const pct = (p.value / mx) * 100;
      const color = p.value > 2000 ? 'var(--err)' : p.value > 1000 ? 'var(--warn)' : 'var(--ok)';

      const row = div('flex items-center gap-3 mb-2');
      row.style.fontSize = '0.78rem';

      const labelDiv = div('mono', p.label);
      labelDiv.style.width = '36px';
      labelDiv.style.flexShrink = '0';
      labelDiv.style.color = 'var(--text-3)';
      labelDiv.style.fontWeight = '600';

      const barWrap = div('', '');
      barWrap.style.flex = '1';
      barWrap.style.height = '8px';
      barWrap.style.background = 'var(--bg-inset)';
      barWrap.style.borderRadius = '4px';
      barWrap.style.overflow = 'hidden';

      const barFill = div('', '');
      barFill.style.height = '100%';
      barFill.style.width = pct + '%';
      barFill.style.background = color;
      barFill.style.borderRadius = '4px';
      barFill.style.transition = 'width 0.4s cubic-bezier(0.22,0.68,0,1)';
      barWrap.appendChild(barFill);

      const valDiv = div('mono', p.value + ' ms');
      valDiv.style.width = '64px';
      valDiv.style.textAlign = 'right';
      valDiv.style.flexShrink = '0';
      valDiv.style.color = 'var(--text)';

      row.appendChild(labelDiv);
      row.appendChild(barWrap);
      row.appendChild(valDiv);
      container.appendChild(row);
    });
  }

  /* ── public API ─────────────────────────────────────────── */

  return { area, sparkline, donut, barRow, latencyBars, PALETTE, formatCompact, hideTooltip };
})();
