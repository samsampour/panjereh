'use strict';

// ---------- text ----------
const T = {
  fa: {
    app: 'پنجره', down: 'دانلود', up: 'آپلود', total: 'مجموع', ksActive: 'کیل‌سوییچ فعال', test: 'تست اتصال',
    tabServers: 'سرورها', tabAdd: 'افزودن', tabSubs: 'اشتراک‌ها', tabSplit: 'برنامه‌ها', tabSettings: 'تنظیمات', tabLogs: 'گزارش',
    search: 'جستجو', pingAll: 'پینگ همه', noProfiles: 'هنوز سروری نداری. از «افزودن» لینک یا اکانت SSH اضافه کن.',
    importTitle: 'وارد کردن', importHelp: 'لینک‌ها (vless, vmess, trojan, ss, hy2, tuic, ssh, wireguard)، لینک اشتراک، فایل کانفیگ، یا متن اکانت SSH را اینجا بچسبان.',
    import: 'وارد کن', fromFile: 'از فایل…', sshTitle: 'اکانت SSH', sshEdit: 'ویرایش اکانت SSH', name: 'نام', mode: 'حالت',
    mDirect: 'مستقیم', mTLS: 'SSL / TLS (SNI)', mPayload: 'HTTP پیلود', mTLSPayload: 'SSL + پیلود', mWS: 'وب‌سوکت', mProxy: 'پروکسی + پیلود', mDNSTT: 'DNSTT (SlowDNS)',
    host: 'آدرس سرور', port: 'پورت', user: 'نام کاربری', password: 'رمز', proxyHost: 'پروکسی (آدرس)', proxyPort: 'پروکسی (پورت)', payload: 'پیلود',
    dnsttDomain: 'دامنه DNSTT', dnsttKey: 'کلید عمومی DNSTT', dnsttResolver: 'ریزالور DNSTT', udpgw: 'پورت UDPGW', connections: 'تعداد اتصال',
    skipHostKey: 'کلید سرور بررسی نشود (توصیه نمی‌شود)', save: 'ذخیره', cancel: 'انصراف', add: 'افزودن', updateAll: 'به‌روزرسانی همه',
    subURL: 'https://...', nameOptional: 'نام (اختیاری)', splitHelp: 'مشخص کن کدام برنامه‌ها از VPN رد شوند. نام برنامه همان نام فایل اجرایی است (مثل firefox).',
    splitOff: 'همه برنامه‌ها با VPN', splitBypass: 'این برنامه‌ها بدون VPN', splitOnly: 'فقط این برنامه‌ها با VPN', appPlaceholder: 'firefox یا /usr/bin/curl',
    installedApps: 'برنامه‌های نصب‌شده', connMode: 'نوع اتصال', modeTun: 'کل سیستم (TUN)', modeProxy: 'فقط پروکسی محلی', proxyPortLocal: 'پورت پروکسی محلی',
    killSwitch: 'کیل‌سوییچ (اگر VPN قطع شد اینترنت هم قطع شود)', allowLAN: 'دسترسی به شبکهٔ محلی', bypassIran: 'سایت‌های ایرانی (.ir) بدون VPN',
    share: 'اشتراک پروکسی با دستگاه‌های دیگر', autoConnect: 'اتصال خودکار هنگام روشن شدن', remoteDNS: 'DNS (از داخل تونل)', dnsStrategy: 'IPv4 / IPv6',
    logLevel: 'سطح گزارش', bypassDomains: 'دامنه‌های بدون VPN (هر خط یکی)', bypassIPs: 'IPهای بدون VPN (CIDR، هر خط یکی)',
    loginTitle: 'نیاز به ورود', loginHelp: 'برنامه را از منو یا با این دستور باز کن:',
    connect: 'اتصال', disconnect: 'قطع', connecting: 'در حال اتصال…', stConnected: 'وصل است', stDisconnected: 'وصل نیست', stConnecting: 'در حال اتصال…', stReconnecting: 'در حال اتصال دوباره…',
    noServer: 'اول یک سرور انتخاب کن', share_: 'کپی لینک', edit: 'ویرایش', del: 'حذف', confirmDel: 'حذف شود؟', copied: 'لینک کپی شد', saved: 'ذخیره شد',
    imported: n => `${n} مورد وارد شد`, subsAdded: n => `، ${n} اشتراک`, skipped: 'رد شد', manual: 'دستی', update: 'به‌روزرسانی', expires: 'انقضا', used: 'مصرف',
    servers: n => `${n} سرور`, failed: 'ناموفق', udp: 'UDP', ms: 'ms', testing: 'در حال تست…', remove: 'حذف', modeTunBadge: 'کل سیستم', modeProxyBadge: 'پروکسی',
    notRoot: 'سرویس بدون دسترسی روت اجرا شده؛ فقط حالت پروکسی کار می‌کند.', lang: 'English', running: 'در حال اجرا',
  },
  en: {
    app: 'Panjereh', down: 'Down', up: 'Up', total: 'Total', ksActive: 'Kill switch on', test: 'Test',
    tabServers: 'Servers', tabAdd: 'Add', tabSubs: 'Subscriptions', tabSplit: 'Apps', tabSettings: 'Settings', tabLogs: 'Log',
    search: 'Search', pingAll: 'Ping all', noProfiles: 'No servers yet. Add a link or an SSH account under "Add".',
    importTitle: 'Import', importHelp: 'Paste links (vless, vmess, trojan, ss, hy2, tuic, ssh, wireguard), a subscription URL, a config file or an SSH account text.',
    import: 'Import', fromFile: 'From file…', sshTitle: 'SSH account', sshEdit: 'Edit SSH account', name: 'Name', mode: 'Mode',
    mDirect: 'Direct', mTLS: 'SSL / TLS (SNI)', mPayload: 'HTTP payload', mTLSPayload: 'SSL + payload', mWS: 'WebSocket', mProxy: 'Proxy + payload', mDNSTT: 'DNSTT (SlowDNS)',
    host: 'Server', port: 'Port', user: 'User name', password: 'Password', proxyHost: 'Proxy host', proxyPort: 'Proxy port', payload: 'Payload',
    dnsttDomain: 'DNSTT domain', dnsttKey: 'DNSTT public key', dnsttResolver: 'DNSTT resolver', udpgw: 'UDPGW port', connections: 'Connections',
    skipHostKey: 'Do not check the server key (not recommended)', save: 'Save', cancel: 'Cancel', add: 'Add', updateAll: 'Update all',
    subURL: 'https://...', nameOptional: 'Name (optional)', splitHelp: 'Choose which apps use the VPN. An app is its program name (like firefox).',
    splitOff: 'All apps through VPN', splitBypass: 'These apps skip the VPN', splitOnly: 'Only these apps use the VPN', appPlaceholder: 'firefox or /usr/bin/curl',
    installedApps: 'Installed apps', connMode: 'Connection type', modeTun: 'Whole system (TUN)', modeProxy: 'Local proxy only', proxyPortLocal: 'Local proxy port',
    killSwitch: 'Kill switch (block the internet if the VPN drops)', allowLAN: 'Allow local network', bypassIran: 'Iranian sites (.ir) without VPN',
    share: 'Share the proxy with other devices', autoConnect: 'Connect at startup', remoteDNS: 'DNS (through the tunnel)', dnsStrategy: 'IPv4 / IPv6',
    logLevel: 'Log level', bypassDomains: 'Domains without VPN (one per line)', bypassIPs: 'IPs without VPN (CIDR, one per line)',
    loginTitle: 'Login needed', loginHelp: 'Open the app from the menu or with:',
    connect: 'Connect', disconnect: 'Disconnect', connecting: 'Connecting…', stConnected: 'Connected', stDisconnected: 'Not connected', stConnecting: 'Connecting…', stReconnecting: 'Reconnecting…',
    noServer: 'Choose a server first', share_: 'Copy link', edit: 'Edit', del: 'Delete', confirmDel: 'Delete?', copied: 'Link copied', saved: 'Saved',
    imported: n => `${n} imported`, subsAdded: n => `, ${n} subscription(s)`, skipped: 'skipped', manual: 'Manual', update: 'Update', expires: 'Expires', used: 'Used',
    servers: n => `${n} servers`, failed: 'failed', udp: 'UDP', ms: 'ms', testing: 'Testing…', remove: 'Remove', modeTunBadge: 'System-wide', modeProxyBadge: 'Proxy',
    notRoot: 'The service runs without root; only proxy mode works.', lang: 'فارسی', running: 'running',
  },
};
let lang = localStorage.getItem('lang') || 'fa';
const t = (k, ...a) => { const v = T[lang][k] ?? T.fa[k] ?? k; return typeof v === 'function' ? v(...a) : v; };

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  document.title = t('app');
  document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-ph]').forEach(el => { el.placeholder = t(el.dataset.i18nPh); });
  $('#lang').textContent = t('lang');
  renderStatus(); renderProfiles(); renderSubs(); renderSplit();
}

// ---------- helpers ----------
const $ = s => document.querySelector(s);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
// Names and addresses take their direction from their own text, so a Latin
// name in the Persian UI is cut at its end, not its beginning.
const bidi =(cls, text) => { const e = el('div', cls, text); e.dir = 'auto'; return e; };

async function api(method, path, body) {
  const r = await fetch('/api' + path, {
    method, headers: { 'Content-Type': 'application/json', 'X-Panjereh': '1' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (r.status === 401) { $('#login').classList.remove('hidden'); throw new Error('login'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

let toastTimer;
function toast(msg) {
  const e = $('#toast'); e.textContent = msg; e.classList.remove('hidden');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => e.classList.add('hidden'), 3500);
}

function human(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(n < 10 ? 1 : 0) : n) + ' ' + u[i];
}

// ---------- state ----------
let status = null, profiles = [], subs = [], settings = null, selected = localStorage.getItem('selected') || '';
let busy = false;

// ---------- status ----------
function renderStatus() {
  if (!status) return;
  const s = status, power = $('#power');
  const on = s.state === 'connected', mid = s.state === 'connecting' || s.state === 'reconnecting';
  power.className = 'power' + (on ? ' on' : '') + (mid || busy ? ' busy' : '') + (s.state === 'reconnecting' ? ' err' : '');
  $('#power-label').textContent = busy ? t('connecting') : (s.state === 'disconnected' ? t('connect') : t('disconnect'));
  const key = { connected: 'stConnected', disconnected: 'stDisconnected', connecting: 'stConnecting', reconnecting: 'stReconnecting' }[s.state];
  $('#state-text').textContent = t(key);
  const p = profiles.find(x => x.id === (s.profile_id || selected));
  $('#state-profile').textContent = s.profile_name || (p ? p.name : '');
  $('#down-rate').textContent = human(s.down_rate) + '/s';
  $('#up-rate').textContent = human(s.up_rate) + '/s';
  $('#total').textContent = human(s.up + s.down);
  $('#ks-badge').classList.toggle('hidden', !s.kill_switch_active);
  $('#mode-badge').textContent = s.mode === 'tun' ? t('modeTunBadge') : t('modeProxyBadge') + (s.proxy_addr ? ' ' + s.proxy_addr : '');
  const err = $('#state-error');
  const msg = s.error || (!s.root && s.mode === 'tun' ? t('notRoot') : '');
  err.textContent = msg; err.classList.toggle('hidden', !msg);
}

async function pollStatus() {
  try {
    const prev = status && status.state;
    status = await api('GET', '/status');
    renderStatus();
    if (prev !== status.state) renderProfiles();
  } catch (e) { /* shown elsewhere */ }
}

$('#power').addEventListener('click', async () => {
  if (busy || !status) return;
  try {
    if (status.state !== 'disconnected') {
      busy = true; renderStatus();
      status = await api('POST', '/disconnect');
    } else {
      if (!selected || !profiles.find(p => p.id === selected)) { toast(t('noServer')); return; }
      busy = true; renderStatus();
      status = await api('POST', '/connect', { id: selected });
    }
  } catch (e) { toast(e.message); await pollStatus(); }
  busy = false; renderStatus(); renderProfiles();
});

$('#test').addEventListener('click', async () => {
  $('#test-result').textContent = t('testing');
  try {
    const r = await api('POST', '/test');
    $('#test-result').textContent = r.error ? r.error : r.ms + ' ms';
  } catch (e) { $('#test-result').textContent = e.message; }
});

// ---------- tabs ----------
let logTimer;
document.querySelectorAll('.tab').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(x => x.classList.toggle('active', x === b));
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('hidden', p.id !== 'tab-' + b.dataset.tab));
  clearInterval(logTimer);
  if (b.dataset.tab === 'logs') { loadLogs(); logTimer = setInterval(loadLogs, 2000); }
  if (b.dataset.tab === 'subs') loadSubs();
  if (b.dataset.tab === 'split') loadApps();
}));

// ---------- profiles ----------
function kindLabel(p) {
  let k = p.kind;
  if (p.ssh) {
    const s = p.ssh;
    if (s.dnstt) k += ' · dnstt';
    else if (s.tls && s.payload) k += ' · ssl+payload';
    else if (s.tls) k += ' · ssl';
    else if (s.proxy_host) k += ' · proxy';
    else if (s.payload) k += ' · payload';
  } else if (p.proxy && p.proxy.network && p.proxy.network !== 'tcp') k += ' · ' + p.proxy.network;
  if (p.proxy && p.proxy.security === 'reality') k += ' · reality';
  return k;
}

function pingCell(ms) {
  const c = el('span', 'ping');
  if (ms === -1) { c.textContent = t('failed'); c.classList.add('bad'); }
  else if (ms === -2) { c.textContent = t('udp'); }
  else if (ms > 0) { c.textContent = ms + ' ' + t('ms'); c.classList.add(ms < 250 ? 'good' : ms < 700 ? 'mid' : 'bad'); }
  return c;
}

function endpoint(p) {
  const s = p.ssh || p.proxy || p.wireguard;
  if (!s) return '';
  const h = s.proxy_host || s.host || s.server || '', port = s.proxy_port || s.port || '';
  return h.includes(':') ? `[${h}]:${port}` : `${h}:${port}`;
}

async function loadProfiles() {
  try { profiles = await api('GET', '/profiles'); } catch (e) { return; }
  if (!selected && profiles.length) selected = profiles[0].id;
  renderProfiles(); renderStatus();
}

function renderProfiles() {
  const box = $('#profile-list'); box.textContent = '';
  const q = $('#search').value.trim().toLowerCase();
  const groups = new Map();
  for (const p of profiles) {
    if (q && !(p.name.toLowerCase().includes(q) || endpoint(p).includes(q))) continue;
    const g = p.group || '';
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(p);
  }
  $('#no-profiles').classList.toggle('hidden', profiles.length > 0);
  const subName = id => (subs.find(s => s.id === id) || {}).name || id;
  const active = status && status.state !== 'disconnected' ? status.profile_id : '';
  for (const [g, list] of groups) {
    if (groups.size > 1 || g) box.append(el('div', 'group-title', g ? subName(g) : t('manual')));
    for (const p of list) {
      const row = el('div', 'item' + (p.id === (active || selected) ? ' active' : ''));
      const main = el('div', 'main');
      main.append(bidi('title', p.name), bidi('sub', endpoint(p)));
      const actions = el('div', 'actions');
      const copy = el('button', 'ghost small', t('share_'));
      copy.type = 'button';
      copy.addEventListener('click', async ev => {
        ev.stopPropagation();
        try { const r = await api('GET', `/profiles/${p.id}/link`); await navigator.clipboard.writeText(r.link); toast(t('copied')); }
        catch (e) { toast(e.message); }
      });
      actions.append(copy);
      if (p.ssh) {
        const ed = el('button', 'ghost small', t('edit')); ed.type = 'button';
        ed.addEventListener('click', ev => { ev.stopPropagation(); editSSH(p); });
        actions.append(ed);
      }
      const del = el('button', 'ghost small danger', t('del')); del.type = 'button';
      del.addEventListener('click', async ev => {
        ev.stopPropagation();
        if (!confirm(t('confirmDel') + '\n' + p.name)) return;
        try { await api('DELETE', `/profiles/${p.id}`); await loadProfiles(); } catch (e) { toast(e.message); }
      });
      actions.append(del);
      row.append(el('span', 'kind', kindLabel(p)), main, pingCell(p.ping_ms), actions);
      row.addEventListener('click', () => { selected = p.id; localStorage.setItem('selected', p.id); renderProfiles(); renderStatus(); });
      row.addEventListener('dblclick', async () => {
        selected = p.id; busy = true; renderStatus();
        try { status = await api('POST', '/connect', { id: p.id }); } catch (e) { toast(e.message); }
        busy = false; await pollStatus(); renderProfiles();
      });
      box.append(row);
    }
  }
}
$('#search').addEventListener('input', renderProfiles);
$('#ping-all').addEventListener('click', async () => {
  const b = $('#ping-all'); b.disabled = true;
  try { await api('POST', '/ping', { ids: [] }); await loadProfiles(); } catch (e) { toast(e.message); }
  b.disabled = false;
});

// ---------- import ----------
async function doImport(text) {
  if (!text.trim()) return;
  $('#import-result').textContent = '…';
  try {
    const r = await api('POST', '/import', { text });
    let msg = t('imported', r.added) + (r.subscriptions ? t('subsAdded', r.subscriptions) : '');
    if (r.errors && r.errors.length) msg += ' — ' + t('skipped') + ': ' + r.errors.join(' | ');
    $('#import-result').textContent = msg;
    if (r.added) $('#import-text').value = '';
    await loadProfiles(); await loadSubs();
  } catch (e) { $('#import-result').textContent = e.message; }
}
$('#import-btn').addEventListener('click', () => doImport($('#import-text').value));
$('#import-file').addEventListener('change', async ev => {
  const f = ev.target.files[0]; if (!f) return;
  await doImport(await f.text()); ev.target.value = '';
});

// ---------- SSH form ----------
const PRESETS = {
  ws: 'GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==[crlf]Sec-WebSocket-Version: 13[crlf]User-Agent: [ua][crlf][crlf]',
  connect: 'CONNECT [host_port] [protocol][crlf]Host: [host_port][crlf][crlf]',
  get: 'GET / HTTP/1.1[crlf]Host: example.com[crlf]Connection: Keep-Alive[crlf][crlf]',
};
const form = $('#ssh-form');
function sshMode() {
  const m = form.mode.value;
  const show = (cls, on) => form.querySelectorAll('.' + cls).forEach(e => e.classList.toggle('hidden', !on));
  show('m-tls', m === 'tls' || m === 'tls-payload');
  show('m-payload', m === 'payload' || m === 'tls-payload' || m === 'ws' || m === 'proxy');
  show('m-proxy', m === 'proxy');
  show('m-dnstt', m === 'dnstt');
  if (m === 'ws' && !form.payload.value) form.payload.value = PRESETS.ws;
}
form.mode.addEventListener('change', sshMode);
form.querySelectorAll('[data-preset]').forEach(b => b.addEventListener('click', () => { form.payload.value = PRESETS[b.dataset.preset]; }));

function editSSH(p) {
  document.querySelector('.tab[data-tab="add"]').click();
  const s = p.ssh;
  form.id.value = p.id; form.name.value = p.name; form.host.value = s.host; form.port.value = s.port;
  form.user.value = s.user; form.password.value = s.password || ''; form.sni.value = s.sni || '';
  form.payload.value = s.payload || ''; form.proxy_host.value = s.proxy_host || ''; form.proxy_port.value = s.proxy_port || '';
  form.udpgw.value = s.udpgw || ''; form.connections.value = s.connections || 1; form.skip_host_key.checked = !!s.skip_host_key;
  form.dnstt_domain.value = s.dnstt ? s.dnstt.domain : ''; form.dnstt_pubkey.value = s.dnstt ? s.dnstt.pubkey : '';
  form.dnstt_resolver.value = s.dnstt ? s.dnstt.resolver : 'udp:8.8.8.8:53';
  form.mode.value = s.dnstt ? 'dnstt' : s.proxy_host ? 'proxy' : s.tls && s.payload ? 'tls-payload' : s.tls ? 'tls' : s.payload ? (s.payload.includes('websocket') ? 'ws' : 'payload') : 'direct';
  form.dataset.hostKey = s.host_key || '';
  $('#ssh-title').textContent = t('sshEdit');
  $('#ssh-cancel').classList.remove('hidden');
  sshMode(); form.scrollIntoView({ behavior: 'smooth' });
}
function resetSSH() {
  form.reset(); form.id.value = ''; form.dataset.hostKey = '';
  $('#ssh-title').textContent = t('sshTitle'); $('#ssh-cancel').classList.add('hidden'); sshMode();
}
$('#ssh-cancel').addEventListener('click', resetSSH);

form.addEventListener('submit', async ev => {
  ev.preventDefault();
  const m = form.mode.value, n = v => parseInt(v, 10) || 0;
  const ssh = {
    host: form.host.value.trim(), port: n(form.port.value), user: form.user.value.trim(), password: form.password.value,
    tls: m === 'tls' || m === 'tls-payload', sni: (m === 'tls' || m === 'tls-payload') ? form.sni.value.trim() : '',
    payload: ['payload', 'tls-payload', 'ws', 'proxy'].includes(m) ? form.payload.value : '',
    udpgw: n(form.udpgw.value), connections: n(form.connections.value) || 1, skip_host_key: form.skip_host_key.checked,
    host_key: form.dataset.hostKey || '',
  };
  if (m === 'proxy') { ssh.proxy_host = form.proxy_host.value.trim(); ssh.proxy_port = n(form.proxy_port.value); }
  if (m === 'dnstt') ssh.dnstt = { domain: form.dnstt_domain.value.trim(), pubkey: form.dnstt_pubkey.value.trim(), resolver: form.dnstt_resolver.value.trim() };
  const p = { id: form.id.value, name: form.name.value.trim() || 'SSH ' + ssh.host, kind: 'ssh', ssh };
  try {
    const saved = await api('POST', '/profiles', p);
    $('#ssh-result').textContent = t('saved');
    selected = saved.id; localStorage.setItem('selected', saved.id);
    resetSSH(); await loadProfiles();
  } catch (e) { $('#ssh-result').textContent = e.message; }
});

// ---------- subscriptions ----------
async function loadSubs() {
  try { subs = await api('GET', '/subs'); } catch (e) { return; }
  renderSubs(); renderProfiles();
}
function renderSubs() {
  const box = $('#sub-list'); box.textContent = '';
  for (const s of subs) {
    const row = el('div', 'item'), main = el('div', 'main');
    const count = profiles.filter(p => p.group === s.id).length;
    main.append(bidi('title', s.name + ' — ' + t('servers', count)));
    const info = [];
    if (s.total) info.push(t('used') + ': ' + human(s.upload + s.download) + ' / ' + human(s.total));
    if (s.expire) info.push(t('expires') + ': ' + new Date(s.expire * 1000).toLocaleDateString(lang === 'fa' ? 'fa-IR' : 'en-GB'));
    if (s.error) info.push('⚠ ' + s.error);
    main.append(bidi('sub', info.join(' · ') || s.url));
    if (s.total) { const bar = el('div', 'usage'), f = el('span'); f.style.width = Math.min(100, 100 * (s.upload + s.download) / s.total) + '%'; bar.append(f); main.append(bar); }
    const actions = el('div', 'actions');
    const up = el('button', 'ghost small', t('update')); up.type = 'button';
    up.addEventListener('click', async () => { up.disabled = true; try { await api('POST', `/subs/${s.id}/update`); } catch (e) { toast(e.message); } await loadProfiles(); await loadSubs(); });
    const del = el('button', 'ghost small danger', t('del')); del.type = 'button';
    del.addEventListener('click', async () => { if (!confirm(t('confirmDel') + '\n' + s.name)) return; try { await api('DELETE', `/subs/${s.id}`); } catch (e) { toast(e.message); } await loadProfiles(); await loadSubs(); });
    actions.append(up, del);
    row.append(main, actions); box.append(row);
  }
}
$('#sub-form').addEventListener('submit', async ev => {
  ev.preventDefault();
  const f = ev.target; $('#sub-result').textContent = '…';
  try {
    const r = await api('POST', '/subs', { url: f.url.value.trim(), name: f.name.value.trim() });
    $('#sub-result').textContent = t('servers', r.added); f.reset();
  } catch (e) { $('#sub-result').textContent = e.message; }
  await loadProfiles(); await loadSubs();
});
$('#sub-update-all').addEventListener('click', async () => {
  $('#sub-result').textContent = '…';
  try { const r = await api('POST', '/subs/all/update'); $('#sub-result').textContent = (r.errors || []).join(' | ') || t('saved'); } catch (e) { $('#sub-result').textContent = e.message; }
  await loadProfiles(); await loadSubs();
});

// ---------- settings ----------
async function loadSettings() {
  try { settings = await api('GET', '/settings'); } catch (e) { return; }
  const f = $('#settings-form');
  for (const k of ['mode', 'proxy_port', 'remote_dns', 'dns_strategy', 'log_level']) f[k].value = settings[k];
  f.mtu.value = settings.mtu || '';
  for (const k of ['kill_switch', 'allow_lan', 'bypass_iran', 'proxy_share', 'auto_connect']) f[k].checked = !!settings[k];
  f.bypass_domains.value = (settings.bypass_domains || []).join('\n');
  f.bypass_ips.value = (settings.bypass_ips || []).join('\n');
  renderSplit();
}
async function saveSettings(patch) {
  settings = await api('PUT', '/settings', Object.assign({}, settings, patch));
  return settings;
}
$('#settings-form').addEventListener('submit', async ev => {
  ev.preventDefault();
  const f = ev.target, lines = v => v.split('\n').map(x => x.trim()).filter(Boolean);
  try {
    await saveSettings({
      mode: f.mode.value, proxy_port: parseInt(f.proxy_port.value, 10), remote_dns: f.remote_dns.value.trim(),
      dns_strategy: f.dns_strategy.value, log_level: f.log_level.value, mtu: parseInt(f.mtu.value, 10) || 0,
      kill_switch: f.kill_switch.checked, allow_lan: f.allow_lan.checked, bypass_iran: f.bypass_iran.checked,
      proxy_share: f.proxy_share.checked, auto_connect: f.auto_connect.checked,
      bypass_domains: lines(f.bypass_domains.value), bypass_ips: lines(f.bypass_ips.value),
    });
    $('#settings-result').textContent = t('saved');
    await loadSettings(); await pollStatus();
  } catch (e) { $('#settings-result').textContent = e.message; }
});

// ---------- split tunnelling ----------
function renderSplit() {
  if (!settings) return;
  document.querySelectorAll('#split-mode input').forEach(r => { r.checked = r.value === settings.split_mode; });
  const box = $('#split-apps'); box.textContent = '';
  for (const a of settings.split_apps || []) {
    const chip = el('span', 'chip', a), x = el('button', '', '×');
    x.type = 'button'; x.title = t('remove');
    x.addEventListener('click', () => setApps((settings.split_apps || []).filter(v => v !== a)));
    chip.append(x); box.append(chip);
  }
}
async function setApps(apps, mode) {
  try { await saveSettings({ split_apps: apps, split_mode: mode || settings.split_mode }); renderSplit(); toast(t('saved')); }
  catch (e) { toast(e.message); }
}
document.querySelectorAll('#split-mode input').forEach(r => r.addEventListener('change', () => setApps(settings.split_apps || [], r.value)));
$('#split-form').addEventListener('submit', ev => {
  ev.preventDefault();
  const v = ev.target.app.value.trim(); if (!v) return;
  const apps = settings.split_apps || [];
  if (!apps.includes(v)) setApps(apps.concat(v));
  ev.target.reset();
});
async function loadApps() {
  let a; try { a = await api('GET', '/apps'); } catch (e) { return; }
  const dl = $('#app-options'); dl.textContent = '';
  const names = new Set(a.desktop.map(x => x.process).concat(a.running));
  for (const n of names) { const o = el('option'); o.value = n; dl.append(o); }
  const grid = $('#installed-apps'); grid.textContent = '';
  for (const app of a.desktop) {
    const b = el('button', 'ghost'); b.type = 'button';
    b.append(el('span', '', app.name), el('small', '', app.process));
    b.addEventListener('click', () => { const apps = settings.split_apps || []; if (!apps.includes(app.process)) setApps(apps.concat(app.process)); });
    grid.append(b);
  }
}

// ---------- logs ----------
async function loadLogs() {
  try {
    const l = await api('GET', '/logs?n=400');
    const pre = $('#logs'), atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
    pre.textContent = l.lines.join('\n');
    if (atEnd) pre.scrollTop = pre.scrollHeight;
  } catch (e) { /* ignore */ }
}

// ---------- start ----------
$('#lang').addEventListener('click', () => { lang = lang === 'fa' ? 'en' : 'fa'; localStorage.setItem('lang', lang); applyLang(); });
(async () => {
  applyLang(); sshMode();
  await pollStatus();
  await Promise.all([loadProfiles(), loadSubs(), loadSettings()]);
  setInterval(pollStatus, 1000);
})();
