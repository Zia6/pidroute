// One snapshot per visible tick. A deliberate app change or reset supersedes
// a pending read, so stale replies cannot restore a cleared chart.
const trafficView = (() => {
  const byId = id => document.getElementById(id);
  const rows = new Map();
  const chart = byId('trafficChart');
  const focusButton = byId('trafficFocus');
  const resetButton = byId('resetTraffic');
  let focus = null;
  let snapshot = null;
  let revision = 0;
  let pending = false;
  let cursor = null;

  function size(value) {
    if (!value || value < 0) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
    const exp = Math.min(units.length - 1, Math.floor(Math.log2(value) / 10));
    const scaled = value / 1024 ** exp;
    return scaled.toFixed(exp && scaled < 100 ? 1 : 0) + ' ' + units[exp];
  }

  function duration(seconds) {
    const pad = n => String(n).padStart(2, '0');
    return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60].map(pad).join(':');
  }

  const combined = sample => sample.sent + sample.received;
  const add = (a, b) => ({ sent: a.sent + b.sent, received: a.received + b.received });
  const displayName = program => program || t('trafficOther');

  async function request(clear = false) {
    const id = ++revision;
    pending = true;
    if (clear) resetButton.disabled = true;
    try {
      const result = await rpc(clear ? 'clearTraffic' : 'getTraffic', { focus });
      if (id !== revision) return;
      if (!result || result.history?.length !== 60 || !Array.isArray(result.programs)) {
        showToast(t('trafficError'), 'error');
        return;
      }
      snapshot = result;
      focus = result.focus ?? null;
      render();
    } finally {
      if (id === revision) {
        pending = false;
        resetButton.disabled = !snapshot?.programs.length;
      }
    }
  }

  function select(program) {
    if (resetButton.disabled && snapshot?.programs.length) return;
    focus = program === focus ? null : program;
    cursor = null;
    request();
  }

  function draw(history) {
    const max = Math.max(1, ...history.map(p => Math.max(p.sent, p.received)));
    const top = Math.max(1024, 2 ** Math.ceil(Math.log2(max)));
    const points = key => history.map((p, i) => (i ? 'L' : 'M') + (i * 10) + ' ' +
      (120 - 120 * p[key] / top).toFixed(2)).join(' ');
    const down = points('received');
    byId('trafficLineDown').setAttribute('d', down);
    byId('trafficFill').setAttribute('d', down + ' L590 120 L0 120 Z');
    byId('trafficLineUp').setAttribute('d', points('sent'));
    byId('trafficMax').textContent = size(top) + '/s';
    byId('trafficMid').textContent = size(top / 2) + '/s';
    describePoint();
  }

  function describePoint() {
    const point = snapshot?.history[cursor];
    const marker = byId('trafficCrosshair');
    const hint = byId('trafficHint');
    marker.hidden = hint.hidden = !point;
    let label = t('trafficChart');
    if (point) {
      const x = (cursor * 100 / 59).toFixed(2) + '%';
      marker.style.left = hint.style.left = x;
      hint.classList.toggle('leftwards', cursor > 29);
      hint.textContent = t('trafficAgo').replace('{n}', 60 - cursor) +
        '  ↓ ' + size(point.received) + '/s  ↑ ' + size(point.sent) + '/s';
      label += ' ' + hint.textContent;
    }
    chart.setAttribute('aria-label', label);
  }

  chart.addEventListener('mousemove', event => {
    const box = chart.getBoundingClientRect();
    cursor = Math.min(59, Math.max(0, Math.round(59 * (event.clientX - box.left) / box.width)));
    describePoint();
  });
  function hidePoint() { cursor = null; describePoint(); }
  chart.addEventListener('mouseleave', hidePoint);
  chart.addEventListener('blur', hidePoint);
  chart.addEventListener('keydown', event => {
    if (event.key === 'Escape') return hidePoint();
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    if (event.key === 'Home') cursor = 0;
    else if (event.key === 'End') cursor = 59;
    else cursor = Math.min(59, Math.max(0, (cursor ?? 59) + (event.key === 'ArrowRight' ? 1 : -1)));
    describePoint();
  });

  function createRow(program) {
    const row = document.createElement('tr');
    const name = document.createElement('button');
    name.type = 'button';
    name.className = 'traffic-name';
    name.addEventListener('click', () => select(program));
    row.insertCell().append(name);
    const speed = row.insertCell(), down = row.insertCell(), up = row.insertCell(), total = row.insertCell();
    const activity = document.createElement('button');
    activity.type = 'button';
    activity.className = 'traffic-activity';
    activity.addEventListener('click', () => showProgramActivity(program));
    row.insertCell().append(activity);
    activity.hidden = !program;
    return { row, name, speed, down, up, total, activity };
  }

  function renderTable(programs) {
    const body = byId('trafficRows');
    const sort = byId('trafficSort').value;
    const score = p => sort === 'rate' ? combined(p.rate) :
      sort === 'total' ? combined(p.total) : p.total[sort];
    const ordered = [...programs].sort((a, b) => score(b) - score(a) || a.program.localeCompare(b.program));
    const present = new Set(programs.map(p => p.program));
    for (const [name, item] of rows) {
      if (!present.has(name)) { item.row.remove(); rows.delete(name); }
    }
    const peak = ordered.length ? Math.max(1, score(ordered[0])) : 1;
    ordered.forEach((p, i) => {
      const entry = rows.get(p.program) ?? createRow(p.program);
      rows.set(p.program, entry);
      const { row, name, speed, down, up, total, activity } = entry;
      name.title = name.textContent = displayName(p.program);
      name.setAttribute('aria-pressed', String(focus === p.program));
      name.style.setProperty('--usage', (100 * score(p) / peak).toFixed(2) + '%');
      speed.textContent = size(combined(p.rate)) + '/s';
      down.textContent = size(p.total.received);
      up.textContent = size(p.total.sent);
      total.textContent = size(combined(p.total));
      activity.textContent = t('trafficActivity') + ' ↗';
      activity.setAttribute('aria-label', t('navLive') + ' · ' + p.program);
      // Preserve button focus while numbers refresh and the order stays the same.
      if (body.children[i] !== row) body.insertBefore(row, body.children[i] || null);
    });
    byId('trafficEmpty').hidden = programs.length > 0;
    byId('trafficLimit').hidden = !present.has('');
  }

  function render() {
    if (!snapshot) return;
    const { history, programs, elapsedSeconds } = snapshot;
    const selected = programs.find(p => p.program === snapshot.focus);
    const total = selected?.total ?? programs.reduce((sum, p) => add(sum, p.total), { sent: 0, received: 0 });
    const rate = history.at(-1);
    focusButton.disabled = !selected;
    focusButton.textContent = selected ? displayName(selected.program) + '  ×' : t('trafficAll');
    focusButton.title = selected ? t('trafficBack') : '';
    byId('trafficElapsed').textContent = t('trafficElapsed').replace('{time}', duration(elapsedSeconds));
    byId('trafficDownRate').textContent = size(rate.received) + '/s';
    byId('trafficUpRate').textContent = size(rate.sent) + '/s';
    byId('trafficReceived').textContent = size(total.received);
    byId('trafficSent').textContent = size(total.sent);
    draw(history);
    renderTable(programs);
  }

  focusButton.addEventListener('click', () => select(null));
  byId('trafficSort').addEventListener('change', render);
  resetButton.addEventListener('click', async () => {
    if (!await showConfirmDialog(t('trafficConfirm'), t('trafficExplain'))) return;
    cursor = null;
    await request(true);
  });
  return { refresh() { if (!pending) return request(); }, render };
})();
