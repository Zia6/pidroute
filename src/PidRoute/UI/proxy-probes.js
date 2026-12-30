// Peer responses are never rendered. Translate the diagnostic vocabulary and
// allow only bounded numeric HTTP/SOCKS reply codes in the visible detail.
const probeInfo = (() => {
  const stages = {
    Connect: ['连接节点', 'Connect to proxy'],
    ProxyTls: ['节点 TLS 握手', 'Proxy TLS'],
    Tunnel: ['建立代理隧道', 'Proxy negotiation'],
    TargetTls: ['测试站点 TLS 握手', 'Test site TLS'],
    Response: ['读取测试站点响应', 'Test site response'],
    Udp: ['申请 UDP 中继', 'UDP relay request']
  };
  const reasons = {
    Timeout: ['等待超时', 'Timed out', '这一步没有及时完成。稍后重试，或对比其他节点。', 'This step took too long. Retry later or compare another proxy.'],
    NameResolution: ['找不到节点', 'DNS failed', '检查节点主机名和本机 DNS。', 'Check the proxy hostname and local DNS.'],
    Refused: ['连接被拒绝', 'Refused', '确认代理已启动，并在这个端口监听。', 'Check that the proxy is running and listening on this port.'],
    Unreachable: ['网络不可达', 'Unreachable', '检查当前网络能否访问这个地址。', 'Check whether this address is reachable from this network.'],
    Closed: ['连接中断', 'Disconnected', '对方提前关闭了连接。检查端口和所选协议是否一致。', 'The connection closed early. Check the port and protocol.'],
    Tls: ['TLS 握手失败', 'TLS failed', '检查节点证书、主机名和系统时间。', 'Check the proxy certificate, hostname and system time.'],
    Credentials: ['认证未通过', 'Auth failed', '检查账号、密码和节点要求的认证方式。', 'Check your credentials and the authentication method required by the proxy.'],
    AuthMethod: ['认证方式不匹配', 'Auth method', '节点未接受可用的认证方式。确认是否需要用户名和密码。', 'No compatible authentication method. Check whether a username and password are required.'],
    Denied: ['节点拒绝请求', 'Denied', '节点策略拒绝了请求。请核对允许访问的目标和端口。', 'The proxy denied this request. Check its permitted destinations and ports.'],
    TunnelRejected: ['代理请求失败', 'Proxy error', '节点没有建立请求的连接。请检查节点策略及上游网络。', 'The proxy declined the connection. Check proxy policy and upstream connectivity.'],
    UdpUnsupported: ['不支持 UDP', 'UDP unsupported', '请选用支持 UDP ASSOCIATE 的普通 SOCKS5 节点。', 'Choose a plain SOCKS5 proxy with UDP ASSOCIATE support.'],
    UdpAddress: ['UDP 中继无效', 'Invalid relay', '仅支持与节点同地址且端口有效的 UDP 中继。', 'The UDP relay must use the proxy address and a valid port.'],
    Protocol: ['响应不符合协议', 'Bad response', '核对端口和节点协议。HTTP 与 SOCKS5 不能混用。', 'Check your port and proxy type. HTTP and SOCKS5 use different protocols.'],
    TargetStatus: ['测试站点异常', 'Site error', '代理隧道已建立，测试站点没有返回 200 或 204。可用实际应用再验证。', 'The tunnel opened but the site did not return 200 or 204. Verify with your application.'],
    Failed: ['测试失败', 'Test failed', '请核对节点设置后重试。', 'Review the proxy settings and try again.']
  };
  function describe(report) {
    const n = appState.settings.language === 'en' ? 1 : 0;
    const stage = Object.hasOwn(stages, report?.stage) ? stages[report.stage][n] : '';
    const reason = Object.hasOwn(reasons, report?.issue) ? reasons[report.issue] : reasons.Failed;
    const http = report?.httpCode, socks = report?.socksReply;
    let code = '';
    if (Number.isInteger(http) && http >= 100 && http <= 599) code = 'HTTP ' + http;
    else if (Number.isInteger(socks) && socks >= 0 && socks <= 255)
      code = 'SOCKS5 0x' + socks.toString(16).padStart(2, '0').toUpperCase();
    let advice = reason[n + 2];
    if (report?.stage === 'TargetTls') {
      advice = ['代理隧道已建立。检查系统时间及测试站点的 TLS 连接。', 'The tunnel opened. Check the clock and the TLS connection to the test site.'][n];
    } else if (report?.stage === 'Response' && report.issue !== 'TargetStatus') {
      advice = ['隧道和 TLS 已建立。测试站点响应异常，可用实际应用再验证。', 'The tunnel and TLS succeeded. Check the test site or try your application.'][n];
    }
    if (!report) advice = ['上次没有记录失败原因。重新测速可查看详情。', 'No details from the previous check. Test again for a diagnosis.'][n];
    return { title: reason[n], detail: [[stage, code].filter(Boolean).join(' · '), advice].filter(Boolean).join(' — ') };
  }
  function message(result, udp) {
    if (!result?.report) {
      if (udp && result?.ok) return t('udpAccepted');
      return result?.message || t('proxyTestFailed');
    }
    if (!result.ok) {
      const { title, detail } = describe(result.report);
      return title + ' · ' + detail;
    }
    if (udp) return t('udpAccepted');
    return t('probeSuccess').replace('{ms}', result.report.rttMs);
  }
  return { describe, message };
})();

// A local listener is only a candidate. Do not infer credentials, change a
// default route, save configuration or contact a test site on discovery.
const localProxyPicker = (() => {
  const panel = document.getElementById('localProxyPanel');
  const list = document.getElementById('localProxyList');
  const status = document.getElementById('localProxyStatus');
  const start = document.getElementById('scanLocalProxies');
  let sequence = 0;
  let candidates = [];
  let loading = false;
  let failed = false;

  function close() {
    sequence++;
    candidates = [];
    loading = false;
    start.disabled = false;
    panel.hidden = true;
    list.replaceChildren();
    status.textContent = '';
  }
  function savedProxy(p) {
    return appState.settings.proxies.find(px =>
      (px.host === '127.0.0.1' || px.host.toLowerCase() === 'localhost') && px.port === p.port);
  }
  function choose(p) {
    const saved = savedProxy(p);
    close();
    if (saved) { openProxyModal(saved.id); return; }
    openProxyModal(null);
    document.getElementById('pxName').value = t('scanLocalName') + ' ' + p.port;
    document.getElementById('pxHost').value = '127.0.0.1';
    document.getElementById('pxPort').value = p.port;
    selectModalProto(p.suggestedProtocol, '');
    invalidateProxyProbe();
    document.getElementById('pxName').focus();
  }
  function render() {
    if (panel.hidden) return;
    status.textContent = t(loading ? 'scanPending' : failed ? 'scanFailed' : candidates.length ? 'scanNotice' : 'scanNone');
    list.replaceChildren(...candidates.map(p => {
      const saved = savedProxy(p);
      const row = document.createElement('button');
      row.className = 'scan-candidate';
      row.type = 'button';
      const name = document.createElement('span');
      name.textContent = '127.0.0.1:' + p.port;
      const hint = document.createElement('span');
      hint.textContent = saved ? t('scanSaved') + ' · ' + saved.name
        : t('scanSuggest') + ' ' + proxyProtocolLabel(p.suggestedProtocol);
      const action = document.createElement('strong');
      action.textContent = t(saved ? 'scanEdit' : 'scanReview');
      row.append(name, hint, action);
      row.onclick = () => choose(p);
      return row;
    }));
  }
  async function scan() {
    if (loading) return;
    close();
    const current = sequence;
    loading = true;
    failed = false;
    start.disabled = true;
    panel.hidden = false;
    render();
    panel.parentElement.scrollTop = 0;
    const response = await rpc('detectLocalProxies');
    if (current !== sequence) return;
    start.disabled = false;
    loading = false;
    failed = !Array.isArray(response?.proxies);
    if (!failed) candidates = response.proxies.filter(p => p?.host === '127.0.0.1' &&
      Number.isInteger(p.port) && p.port > 0 && p.port <= 65535 && ['Http', 'Socks5'].includes(p.suggestedProtocol));
    render();
  }

  start.onclick = scan;
  document.getElementById('closeLocalScan').onclick = () => { close(); start.focus(); };
  return { close, render };
})();
