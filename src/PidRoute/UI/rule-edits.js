// Rule edits carry only the active list. The host keeps one previous list for
// exactly one committed settings revision, including edits made from the tree.
const ruleEdits = (() => {
  const byId = id => document.getElementById(id);
  const notice = byId('ruleChangeNotice');
  const undoButton = byId('undoRuleChange');
  const checksButton = byId('ruleChangeChecks');
  const message = byId('ruleChangeMessage');
  let pending = false;

  function applyState(st) {
    const summary = st.ruleChange;
    notice.hidden = !summary;
    message.textContent = '';
    checksButton.textContent = '';
    checksButton.hidden = !summary?.total;
    if (!summary) {
      message.removeAttribute('title');
      notice.classList.remove('warning');
      return;
    }
    const label = summary.regressions ? 'rulesRegressed' : summary.fixes ? 'rulesFixed'
      : summary.changed ? 'rulesDifferent' : 'rulesApplied';
    message.textContent = t(label).replace('{count}', summary.regressions || summary.fixes || summary.changed);
    message.title = message.textContent;
    notice.classList.toggle('warning', !!summary.regressions);
    if (summary.total) checksButton.textContent = t('checksTitle') + ' ' + summary.passed + '/' + summary.total;
  }

  async function submit(command, request) {
    const current = () => appState.revision === request.revision && getActiveProfile().id === request.profileId;
    if (!current()) return { ok: false, changed: true };
    if (pending) return { ok: false, error: t('rulesBusy') };
    pending = undoButton.disabled = true;
    try {
      const result = await rpc(command, request);
      return current() ? result : { ok: false, changed: true };
    } finally {
      pending = undoButton.disabled = false;
    }
  }

  function save(rules, profileId, revision) {
    return submit('saveRules', { rules, profileId, revision });
  }
  function undo(profileId, revision) {
    return submit('undoRules', { profileId, revision });
  }
  function finish(result) {
    if (result?.state) applyFullState(result.state);
    if (!result?.ok) showToast(result?.error || t('rulesRefresh'), 'error');
    return !!result?.ok;
  }
  async function change(edit, profile = getActiveProfile()) {
    if (profile !== getActiveProfile()) return finish({ ok: false, changed: true });
    const rules = structuredClone(profile.rules || []);
    edit(rules);
    return finish(await save(rules, profile.id, appState.revision));
  }
  undoButton.addEventListener('click', async () => {
    if (!appState.ruleChange || pending) return;
    const result = await undo(getActiveProfile().id, appState.revision);
    if (finish(result)) showToast(t('rulesRestored'), 'success');
  });
  checksButton.addEventListener('click', () => routeCheckView.open());

  return { applyState, save, undo, change };
})();
