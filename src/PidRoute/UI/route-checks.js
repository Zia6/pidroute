// The renderer receives saved inputs only while someone is looking at a check.
// Settings revisions protect the native transaction. A separate ticket makes
// late replies harmless after the user closes or reopens the dialog.
const routeCheckView = (() => {
  const byId = id => document.getElementById(id);
  const dialog = byId('routeChecksDialog');
  const preview = byId('routeDialog');
  const rows = byId('routeCheckRows');
  const summary = byId('routeCheckStatus');
  const run = byId('runRouteChecks');
  const save = byId('saveRouteCheck');
  const saveStatus = byId('saveCheckStatus');
  const openButton = byId('openRouteChecks');
  let candidate = null;
  let ticket = 0;
  let listedRevision = null;

  const label = () => t('checksTitle') + (appState.routeCheckCount ? ' (' + appState.routeCheckCount + ')' : '');
  const updateLabel = () => { openButton.textContent = label(); };
  function element(tag, className, text) {
    const node = document.createElement(tag);
    node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function button(key, onClick, style = '') {
    const node = element('button', 'btn btn-sm ' + style, t(key));
    node.type = 'button';
    node.onclick = onClick;
    return node;
  }
  function failure(code) {
    const known = ['Duplicate', 'Limit', 'Unavailable', 'Invalid', 'SaveError', 'Stale'];
    return t('checksError' + (known.includes(code) ? code : 'SaveError'));
  }

  function clearOffer() {
    candidate = null;
    byId('routeRemember').hidden = true;
    saveStatus.textContent = '';
    save.disabled = true;
    save.textContent = t('checksSave');
  }
  function offer(input, revision) {
    byId('routeRemember').hidden = false;
    if (!revision || revision !== appState.revision) {
      saveStatus.textContent = t('checksRepreview');
      save.disabled = true;
      return;
    }
    candidate = { input, revision };
    save.disabled = false;
  }
  async function remember() {
    if (!candidate || save.disabled) return;
    save.disabled = true;
    const pending = candidate;
    const result = await rpc('addRouteCheck', pending);
    if (appState.revision !== pending.revision) return;
    // The user can edit or close the preview while the save is in flight.
    // Accept committed state without changing a newer preview's controls.
    const samePreview = candidate === pending && preview.open;
    if (result?.ok) {
      if (samePreview) candidate = null;
      applyFullState(result.state);
      if (samePreview) {
        save.textContent = t('checksSaved');
        saveStatus.textContent = '';
      }
    } else if (samePreview) {
      saveStatus.textContent = result?.error === 'Stale' ? t('checksRepreview') : failure(result?.error);
      save.disabled = result?.error !== 'SaveError';
    }
  }

  function clearList() {
    ticket++;
    listedRevision = null;
    rows.replaceChildren();
    summary.textContent = '';
    byId('checksProfile').textContent = '';
    run.disabled = false;
  }
  function close() {
    clearList();
    if (dialog.open) dialog.close();
  }
  function applyState(st, changedProfile) {
    if (changedProfile) {
      clearOffer();
      close();
      return;
    }
    if (candidate && candidate.revision !== st.revision) {
      candidate = null;
      save.disabled = true;
      saveStatus.textContent = t('checksRepreview');
    }
    if (dialog.open && listedRevision && listedRevision !== st.revision) {
      clearList();
      summary.textContent = t('checksErrorStale');
    }
  }
  function outcome(action, proxy) {
    if (!action || !['Proxy', 'Block', 'Direct'].includes(action)) return t('checksInvalid');
    return action === 'Proxy' ? t(action) + ' · ' + (proxy || t('checksMissing')) : t(action);
  }
  function inspect(row) {
    close();
    const input = row.input;
    openRoutePreview([input.program, ...(input.parents || [])], null, input.isUdp ? 'Udp' : 'Tcp');
    byId('routeAddress').value = input.address;
    byId('routePort').value = input.port;
    byId('routeHost').value = input.host || '';
    byId('routeContext').textContent = t('checksExpected') + ' · ' + outcome(row.expected, row.expectedProxy);
    syncPreviewHost();
    runRoutePreview();
  }
  function card(row, index) {
    const c = element('article', 'check-card');
    const input = row.input;
    const correct = row.status === 'Match';
    c.dataset.status = row.status;
    const head = element('div', 'check-heading');
    const chain = [...(input.parents || [])].reverse().concat(input.program);
    const path = element('strong', '', '#' + (index + 1) + '  ' + chain.join(' → '));
    head.append(path, element('span', 'check-verdict', t('checks' + row.status)));
    const addr = input.address || '';
    const ip = addr.includes(':') ? '[' + addr + ']' : addr;
    const target = [input.isUdp ? 'UDP' : 'TCP', input.host, ip + ':' + input.port].filter(Boolean);
    c.append(head, element('div', 'check-address', target.join(' · ')));
    const route = element('div', 'check-outcome');
    route.append(element('span', '', t('checksExpected') + ' · ' + outcome(row.expected, row.expectedProxy)));
    if (!correct) route.append(element('span', '', t('checksNow') + ' · ' + outcome(row.actual, row.actualProxy)));
    const tools = element('div', 'check-tools');
    const explain = button('checksInspect', () => inspect(row), 'inspect-check');
    const remove = button('checksRemove', () => {
      const confirm = button('checksConfirm', () => forget(row.id), 'confirm-check');
      const cancel = button('cancel', () => {
        tools.replaceChildren(explain, remove);
        remove.focus();
      }, 'cancel-check');
      tools.replaceChildren(confirm, cancel);
      cancel.focus();
    }, 'remove-check');
    tools.append(explain, remove);
    const bottom = element('div', 'check-details');
    bottom.append(route, tools);
    c.append(bottom);
    return c;
  }
  function render(list) {
    const passed = list.filter(row => row.status === 'Match').length;
    byId('checksProfile').textContent = getActiveProfile().name;
    summary.textContent = list.length
      ? t('checksSummary').replace('{total}', list.length).replace('{passed}', passed) : t('checksEmpty');
    rows.replaceChildren(...list.map(card));
    run.disabled = false;
  }
  async function forget(id) {
    if (!listedRevision || run.disabled) return;
    const current = ++ticket;
    const revision = listedRevision;
    rows.querySelectorAll('button').forEach(btn => btn.disabled = true);
    run.disabled = true;
    const result = await rpc('removeRouteCheck', { revision, id });
    if (appState.revision !== revision) return;
    const sameList = ticket === current && dialog.open;
    if (result?.ok) {
      if (sameList) listedRevision = result.state.revision;
      applyFullState(result.state);
      if (sameList) render(result.rows);
    } else if (sameList) {
      clearList();
      summary.textContent = failure(result?.error);
    }
  }
  async function open() {
    clearList();
    const current = ticket;
    if (!dialog.open) dialog.showModal();
    summary.textContent = t('checksLoading');
    run.disabled = true;
    const result = await rpc('getRouteChecks');
    if (!dialog.open || current !== ticket) return;
    run.disabled = false;
    if (!result?.ok) {
      summary.textContent = t('checksReadFailed');
      return;
    }
    if (!result.revision || result.revision !== appState.revision ||
        result.profileId !== appState.settings.activeProfileId) {
      summary.textContent = t('checksErrorStale');
      return;
    }
    listedRevision = result.revision;
    render(result.rows);
    dialog.querySelector('.modal-content').scrollTop = 0;
  }

  openButton.onclick = run.onclick = open;
  save.onclick = remember;
  byId('closeRouteChecks').onclick = close;
  byId('newRouteCheck').onclick = () => { close(); openRoutePreview(); };
  // A close event may be delivered after a rapid reopen. Never clear the new list.
  dialog.addEventListener('close', () => { if (!dialog.open) clearList(); });
  preview.addEventListener('close', () => { if (!preview.open) clearOffer(); });
  return { open, close, label, updateLabel, applyState, offer, clearOffer, outcome };
})();

// The user explicitly asks for a what-if comparison. It never calls saveSettings.
const ruleImpact = (() => {
  const byId = id => document.getElementById(id);
  const panel = byId('draftImpact');
  const trigger = byId('rmImpact');
  const editor = byId('ruleModal');
  let generation = 0;
  let checkedRevision;

  function clear() {
    generation++;
    checkedRevision = null;
    panel.hidden = true;
    panel.replaceChildren();
  }
  function update(st) {
    trigger.hidden = !st.routeCheckCount;
    if (checkedRevision && checkedRevision !== st.revision) clear();
  }
  function node(tag, text, name = '') {
    const element = document.createElement(tag);
    element.textContent = text;
    element.className = name;
    return element;
  }
  function show(impact) {
    const headline = t('impactSummary').replaceAll('{total}', impact.total)
      .replace('{before}', impact.passingBefore).replace('{after}', impact.passingAfter);
    const info = [
      t(impact.changes.length ? 'impactChange' : 'impactSame').replace('{count}', impact.changes.length),
      impact.regressions && t('impactBrokenCount').replace('{count}', impact.regressions),
      impact.fixes && t('impactFixedCount').replace('{count}', impact.fixes)
    ].filter(Boolean).join(' · ');
    panel.replaceChildren(node('strong', headline), node('p', info));
    for (const change of impact.changes) {
      const { index, input, kind, expected, expectedProxy, before, after } = change;
      const line = node('article', '', 'impact-row');
      line.dataset.kind = kind;
      const family = [...(input.parents || [])].reverse().concat(input.program).join(' → ');
      const host = input.address?.includes(':') ? '[' + input.address + ']' : input.address;
      const destination = [input.isUdp ? 'UDP' : 'TCP', input.host, host + ':' + input.port].filter(Boolean);
      const from = routeCheckView.outcome(before.action, before.proxy);
      const to = routeCheckView.outcome(after.action, after.proxy);
      line.append(node('strong', '#' + index + ' · ' + t('impact' + kind)),
        node('div', family), node('small', destination.join(' · ')),
        node('div', t('impactBefore') + ' · ' + from + (before.status === 'Unavailable' ? ' (' + t('checksUnavailable') + ')' : '')),
        node('div', t('impactAfter') + ' · ' + to + (after.status === 'Unavailable' ? ' (' + t('checksUnavailable') + ')' : '')),
        node('small', t('checksExpected') + ' · ' + routeCheckView.outcome(expected, expectedProxy)));
      if (from === to && after.action === 'Proxy') line.append(node('small', t('impactSameName')));
      panel.append(line);
    }
    panel.append(node('small', t('impactScope')));
    panel.hidden = false;
    panel.scrollIntoView({ block: 'start' });
  }
  function start(revision) {
    clear();
    checkedRevision = revision;
    return generation;
  }
  function current(token) { return token === generation && editor.classList.contains('open'); }
  editor.addEventListener('input', clear);
  editor.addEventListener('change', clear);
  return { clear, update, start, current, show };
})();
