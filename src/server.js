const express = require('express');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');
const { refreshPiaWireguard } = require('./pia');
const { Watchdog } = require('./watchdog');

const app = express();
app.set('trust proxy', process.env.TRUST_PROXY === 'true');
app.disable('x-powered-by');
const PORT = process.env.PORT || 3000;

// --- Docker Secrets Support ---
// Try to read from /run/secrets/ (Docker Swarm/Compose secrets), fall back to env vars
function getConfigValue(envVar, secretName = null) {
  const secretPath = `/run/secrets/${secretName || envVar.toLowerCase()}`;
  try {
    if (fs.existsSync(secretPath)) {
      return fs.readFileSync(secretPath, 'utf8').trim();
    }
  } catch (_) {}
  return process.env[envVar] || '';
}

// --- PIA refresh helpers ---
function loadPiaCa() {
  const candidates = [
    process.env.PIA_CA_PATH,
    '/run/secrets/pia_ca',
    path.join(__dirname, 'pia-ca.crt'),
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) return fs.readFileSync(candidate, 'utf8');
    } catch (_) {}
  }
  return null;
}

function parseBool(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).trim().toLowerCase());
}

function parsePositiveNumber(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function redact(text) {
  return String(text || '').replace(/pt=[^&\s]+/g, 'pt=<redacted>');
}

function buildPiaConfig(prefix) {
  const user = getConfigValue(`${prefix}PIA_USER`);
  const pass = getConfigValue(`${prefix}PIA_PASS`);
  return {
    user,
    pass,
    region: getConfigValue(`${prefix}PIA_REGION`) || 'nl_amsterdam',
    autoRefresh: parseBool(getConfigValue(`${prefix}AUTO_REFRESH`), false),
    preferSameServer: parseBool(getConfigValue(`${prefix}PREFER_SAME_SERVER`), true),
    refreshIntervalMs: parsePositiveNumber(getConfigValue(`${prefix}REFRESH_INTERVAL`), 60) * 1000,
    refreshAfter: parsePositiveNumber(getConfigValue(`${prefix}REFRESH_AFTER`), 3),
    refreshCooldownMs: parsePositiveNumber(getConfigValue(`${prefix}REFRESH_COOLDOWN`), 1800) * 1000,
  };
}

const piaCa = loadPiaCa();
console.log(`[pia] CA certificate ${piaCa ? 'loaded' : 'not found (refresh disabled)'}`);

// --- Multi-instance configuration ---
// Define multiple gluetun instances via numbered env vars:
//   GLUETUN_1_URL, GLUETUN_1_NAME, GLUETUN_1_API_KEY, GLUETUN_1_USER, GLUETUN_1_PASSWORD
//   GLUETUN_2_URL, GLUETUN_2_NAME, ...
// Or via Docker secrets: gluetun_1_url, gluetun_1_api_key, etc.
// Falls back to legacy single-instance vars (GLUETUN_CONTROL_URL, GLUETUN_API_KEY, etc.)
function parseInstances() {
  const list = [];
  for (let i = 1; i <= 20; i++) {
    const url = getConfigValue(`GLUETUN_${i}_URL`, `gluetun_${i}_url`);
    if (!url) continue;
    // Validate URL at startup (fail-fast)
    try {
      new URL(url);
    } catch (err) {
      console.error(`[startup] Invalid GLUETUN_${i}_URL: ${url}`);
      process.exit(1);
    }
    const pia = buildPiaConfig(`GLUETUN_${i}_`);
    list.push({
      id: String(i),
      name: getConfigValue(`GLUETUN_${i}_NAME`, `gluetun_${i}_name`) || `Instance ${i}`,
      url: url.replace(/\/$/, ''),
      apiKey:   getConfigValue(`GLUETUN_${i}_API_KEY`, `gluetun_${i}_api_key`),
      user:     getConfigValue(`GLUETUN_${i}_USER`, `gluetun_${i}_user`),
      password: getConfigValue(`GLUETUN_${i}_PASSWORD`, `gluetun_${i}_password`),
      pia,
      refreshEnabled: Boolean(pia.user && pia.pass && piaCa),
    });
  }
  if (list.length === 0) {
    // Legacy single-instance fallback
    const legacyUrl = getConfigValue('GLUETUN_CONTROL_URL', 'gluetun_control_url') || 'http://gluetun:8000';
    // Validate URL at startup (fail-fast)
    try {
      new URL(legacyUrl);
    } catch (err) {
      console.error(`[startup] Invalid GLUETUN_CONTROL_URL: ${legacyUrl}`);
      process.exit(1);
    }
    const pia = buildPiaConfig('GLUETUN_');
    list.push({
      id: '1',
      name: getConfigValue('GLUETUN_NAME', 'gluetun_name') || 'Gluetun',
      url: legacyUrl.replace(/\/$/, ''),
      apiKey:   getConfigValue('GLUETUN_API_KEY', 'gluetun_api_key'),
      user:     getConfigValue('GLUETUN_USER', 'gluetun_user'),
      password: getConfigValue('GLUETUN_PASSWORD', 'gluetun_password'),
      pia,
      refreshEnabled: Boolean(pia.user && pia.pass && piaCa),
    });
  }
  return list;
}

const instances = parseInstances();
const instanceMap = new Map(instances.map(inst => [inst.id, inst]));
const watchdogs = new Map();
const refreshRegionOverrides = new Map();

function buildAuthHeadersFor(instance) {
  if (instance.apiKey) {
    return { 'X-API-Key': instance.apiKey };
  }
  if (instance.user && instance.password) {
    const encoded = Buffer.from(`${instance.user}:${instance.password}`).toString('base64');
    return { Authorization: `Basic ${encoded}` };
  }
  return {};
}

function resolveInstance(id) {
  return instanceMap.get(id) || null;
}

// General read rate limiter (covers all /api/* GET routes)
const readLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many requests, please try again later.' },
});

// UI/static route rate limiter – protects filesystem access for SPA index.html
const uiLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 1000, // limit each IP to 1000 requests per windowMs
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many requests for the web UI, please try again later.',
});

app.use('/api/', (req, res, next) => req.method === 'GET' ? readLimiter(req, res, next) : next());

// Security headers
app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

app.use(express.json({ limit: '2kb' }));
app.use(uiLimiter, express.static(path.join(__dirname, 'public')));

async function gluetunFetch(instance, endpoint, method = 'GET', body = null, options = {}) {
  const { timeoutMs = 5000, parse = 'json' } = options;
  const url = `${instance.url}${endpoint}`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  const opts = {
    method,
    signal: controller.signal,
    redirect: 'error',
    headers: {
      ...(body !== null ? { 'Content-Type': 'application/json' } : {}),
      ...buildAuthHeadersFor(instance),
    },
  };
  if (body !== null) opts.body = JSON.stringify(body);
  try {
    const res = await fetch(url, opts);
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`Gluetun returned ${res.status}${text ? ': ' + text.slice(0, 200).trim() : ''}`);
    }
    if (parse === 'text') {
      return res.text();
    }
    return res.json();
  } finally {
    clearTimeout(timeoutId);
  }
}

// --- Helper: aggregate health for one instance ---
// Returns { timestamp, vpnStatus, publicIp, portForwarded, dnsStatus, vpnSettings, allFailed }
// allFailed = true if ALL 5 checks failed (service is completely unreachable)
async function fetchInstanceHealth(instance) {
  const results = await Promise.allSettled([
    gluetunFetch(instance, '/v1/vpn/status'),
    gluetunFetch(instance, '/v1/publicip/ip'),
    gluetunFetch(instance, '/v1/portforward'),
    gluetunFetch(instance, '/v1/dns/status'),
    gluetunFetch(instance, '/v1/vpn/settings'),
  ]);
  results.forEach(r => { if (r.status === 'rejected') console.error(`[upstream][${instance.id}]`, r.reason?.message); });
  const [vpnStatus, publicIp, portForwarded, dnsStatus, vpnSettings] = results.map(r =>
    r.status === 'fulfilled' ? { ok: true, data: r.value } : { ok: false, error: 'Upstream error' }
  );
  const allFailed = results.every(r => r.status === 'rejected');
  return { timestamp: new Date().toISOString(), vpnStatus, publicIp, portForwarded, dnsStatus, vpnSettings, allFailed };
}

// --- PIA key refresh ---
async function probeInstance(instance) {
  try {
    const data = await gluetunFetch(instance, '/v1/publicip/ip');
    return { reachable: true, publicIp: data?.public_ip || '' };
  } catch (err) {
    return { reachable: false, error: err.message };
  }
}

async function refreshInstance(instance, { region, source = 'manual' } = {}) {
  if (!instance.refreshEnabled) {
    throw new Error('PIA refresh is not configured for this instance');
  }
  if (!piaCa) {
    throw new Error('PIA CA certificate is not available');
  }

  const log = (message) => console.log(`[pia:${instance.id}] ${message}`);
  const currentSettings = await gluetunFetch(instance, '/v1/vpn/settings');
  const result = await refreshPiaWireguard({
    user: instance.pia.user,
    pass: instance.pia.pass,
    region: region || instance.pia.region,
    currentSettings,
    preferSameServer: instance.pia.preferSameServer,
    ca: piaCa,
    logger: log,
  });

  const outcome = await gluetunFetch(
    instance,
    '/v1/vpn/settings',
    'PUT',
    result.patch,
    { timeoutMs: 60000, parse: 'text' },
  );
  log(`settings applied: ${String(outcome).trim()}`);

  return {
    source,
    server: { name: result.server.cn, ip: result.server.ip, region: result.server.id },
    peerIp: result.addKey.peerIp,
    outcome: String(outcome).trim(),
  };
}

function refreshStatusFor(instance) {
  const watchdog = watchdogs.get(instance.id);
  const base = watchdog ? watchdog.getStatus() : {
    id: instance.id,
    name: instance.name,
    intervalMs: instance.pia?.refreshIntervalMs ?? null,
    refreshAfter: instance.pia?.refreshAfter ?? null,
    cooldownMs: instance.pia?.refreshCooldownMs ?? null,
    lastCheckAt: null,
    lastReachable: null,
    lastPublicIp: null,
    consecutiveFailures: 0,
    refreshing: false,
    lastRefreshAt: null,
    lastOutcome: null,
    lastError: null,
    nextAllowedAt: null,
  };
  return {
    ...base,
    enabled: watchdog ? watchdog.isRunning() : false,
    refreshEnabled: Boolean(instance.refreshEnabled),
    autoRefresh: Boolean(instance.pia?.autoRefresh),
    region: instance.pia?.region || null,
  };
}

function setupWatchdogs() {
  for (const instance of instances) {
    if (!instance.refreshEnabled) {
      console.log(`[pia:${instance.id}] refresh disabled (PIA user/pass or CA missing)`);
      continue;
    }
    const watchdog = new Watchdog({
      id: instance.id,
      name: instance.name,
      intervalMs: instance.pia.refreshIntervalMs,
      refreshAfter: instance.pia.refreshAfter,
      cooldownMs: instance.pia.refreshCooldownMs,
      probe: () => probeInstance(instance),
      refresh: ({ source }) => refreshInstance(instance, {
        source,
        region: refreshRegionOverrides.get(instance.id),
      }),
      logger: {
        info: (message) => console.log(message),
        warn: (message) => console.warn(message),
        error: (message) => console.error(message),
      },
    });
    watchdogs.set(instance.id, watchdog);
    if (instance.pia.autoRefresh) {
      watchdog.start();
    } else {
      console.log(`[pia:${instance.id}] manual refresh enabled, auto-refresh off (region ${instance.pia.region})`);
    }
  }
}

// --- Instance list endpoint ---
app.get('/api/instances', (req, res) => {
  res.json(instances.map(({ id, name, refreshEnabled, pia }) => ({
    id,
    name,
    refreshEnabled: Boolean(refreshEnabled),
    region: pia?.region || null,
    autoRefresh: Boolean(pia?.autoRefresh),
  })));
});

// --- Per-instance health endpoint ---
app.get('/api/:instanceId/health', async (req, res) => {
  const instance = resolveInstance(req.params.instanceId);
  if (!instance) return res.status(400).json({ ok: false, error: 'Unknown instance ID' });
  const health = await fetchInstanceHealth(instance);
  // Return 503 if all upstream checks failed (service completely unreachable)
  if (health.allFailed) {
    return res.status(503).json({ ok: false, error: 'Service unavailable', ...health });
  }
  res.json({ ok: true, ...health });
});

// --- Legacy aggregate health (instance 1) ---
app.get('/api/health', async (req, res) => {
  const health = await fetchInstanceHealth(instances[0]);
  // Return 503 if all upstream checks failed (service completely unreachable)
  if (health.allFailed) {
    return res.status(503).json({ ok: false, error: 'Service unavailable', ...health });
  }
  res.json({ ok: true, ...health });
});

// --- Legacy individual proxy endpoints (instance 1) ---
app.get('/api/status', async (req, res) => {
  try {
    const data = await gluetunFetch(instances[0], '/v1/vpn/status');
    res.json({ ok: true, data });
  } catch (err) {
    console.error('[upstream]', err.message);
    res.status(502).json({ ok: false, error: 'Upstream error' });
  }
});

app.get('/api/publicip', async (req, res) => {
  try {
    const data = await gluetunFetch(instances[0], '/v1/publicip/ip');
    res.json({ ok: true, data });
  } catch (err) {
    console.error('[upstream]', err.message);
    res.status(502).json({ ok: false, error: 'Upstream error' });
  }
});

app.get('/api/portforwarded', async (req, res) => {
  try {
    const data = await gluetunFetch(instances[0], '/v1/portforward');
    res.json({ ok: true, data });
  } catch (err) {
    console.error('[upstream]', err.message);
    res.status(502).json({ ok: false, error: 'Upstream error' });
  }
});

app.get('/api/settings', async (req, res) => {
  try {
    const data = await gluetunFetch(instances[0], '/v1/vpn/settings');
    res.json({ ok: true, data });
  } catch (err) {
    console.error('[upstream]', err.message);
    res.status(502).json({ ok: false, error: 'Upstream error' });
  }
});

app.get('/api/dns', async (req, res) => {
  try {
    const data = await gluetunFetch(instances[0], '/v1/dns/status');
    res.json({ ok: true, data });
  } catch (err) {
    console.error('[upstream]', err.message);
    res.status(502).json({ ok: false, error: 'Upstream error' });
  }
});

// VPN control actions
const vpnActionLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many requests, please try again later.' },
});

// Rate limiting for SPA/static index route
const staticLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many requests, please try again later.' },
});

// --- Per-instance VPN control ---
app.put('/api/:instanceId/vpn/:action', vpnActionLimiter, async (req, res) => {
  const instance = resolveInstance(req.params.instanceId);
  if (!instance) return res.status(400).json({ ok: false, error: 'Unknown instance ID' });
  const { action } = req.params;
  const allowed = ['start', 'stop'];
  if (!allowed.includes(action)) {
    return res.status(400).json({ ok: false, error: 'Invalid action. Use start or stop.' });
  }
  try {
    const data = await gluetunFetch(
      instance,
      '/v1/vpn/status',
      'PUT',
      { status: action === 'start' ? 'running' : 'stopped' }
    );
    res.json({ ok: true, data });
  } catch (err) {
    console.error(`[upstream][${instance.id}]`, err.message);
    res.status(502).json({ ok: false, error: 'Upstream error' });
  }
});

// --- Legacy VPN control (instance 1) ---
app.put('/api/vpn/:action', vpnActionLimiter, async (req, res) => {
  const { action } = req.params;
  const allowed = ['start', 'stop'];
  if (!allowed.includes(action)) {
    return res.status(400).json({ ok: false, error: 'Invalid action. Use start or stop.' });
  }
  try {
    const data = await gluetunFetch(
      instances[0],
      '/v1/vpn/status',
      'PUT',
      { status: action === 'start' ? 'running' : 'stopped' }
    );
    res.json({ ok: true, data });
  } catch (err) {
    console.error('[upstream]', err.message);
    res.status(502).json({ ok: false, error: 'Upstream error' });
  }
});

// --- PIA WireGuard key refresh ---
const refreshLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 6,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many refresh requests, please try again later.' },
});

app.get('/api/:instanceId/refresh-status', (req, res) => {
  const instance = resolveInstance(req.params.instanceId);
  if (!instance) return res.status(400).json({ ok: false, error: 'Unknown instance ID' });
  res.json({ ok: true, ...refreshStatusFor(instance) });
});

app.post('/api/:instanceId/refresh', refreshLimiter, async (req, res) => {
  const instance = resolveInstance(req.params.instanceId);
  if (!instance) return res.status(400).json({ ok: false, error: 'Unknown instance ID' });
  if (!instance.refreshEnabled) {
    return res.status(400).json({ ok: false, error: 'PIA refresh is not configured for this instance' });
  }

  const region = typeof req.body?.region === 'string' && req.body.region.trim()
    ? req.body.region.trim()
    : undefined;

  const watchdog = watchdogs.get(instance.id);
  if (watchdog) {
    if (region) refreshRegionOverrides.set(instance.id, region);
    try {
      const result = await watchdog.triggerNow({ ignoreCooldown: true, source: 'manual' });
      if (result.started === false) {
        return res.status(409).json({ ok: false, error: result.reason || 'refresh already in progress' });
      }
      if (!result.ok) {
        return res.status(502).json({ ok: false, error: redact(result.error || 'refresh failed') });
      }
      return res.json({ ok: true, ...result.result });
    } catch (err) {
      console.error(`[pia:${instance.id}] manual refresh failed:`, err.message);
      return res.status(502).json({ ok: false, error: redact(err.message) });
    } finally {
      refreshRegionOverrides.delete(instance.id);
    }
  }

  try {
    const result = await refreshInstance(instance, { region, source: 'manual' });
    return res.json({ ok: true, ...result });
  } catch (err) {
    console.error(`[pia:${instance.id}] manual refresh failed:`, err.message);
    return res.status(502).json({ ok: false, error: redact(err.message) });
  }
});

// 404 for undefined /api/* routes – must come before SPA catch-all
app.use('/api/', (req, res) => res.status(404).json({ ok: false, error: 'Not found' }));

app.get('*', staticLimiter, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Global error handler – catches synchronous throws and next(err) calls
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('[error]', err.message);
  res.status(500).json({ ok: false, error: 'Internal server error' });
});

setupWatchdogs();

app.listen(PORT, () => {
  console.log(`Gluetun Web UI running on port ${PORT}`);
  instances.forEach(inst => console.log(`  [${inst.id}] ${inst.name} → ${inst.url}`));
});
