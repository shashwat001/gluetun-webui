/*
 * PIA (Private Internet Access) WireGuard key refresh helpers.
 *
 * This module only talks to PIA. It does not know about gluetun and does not
 * change any settings. The caller is expected to take the returned `patch`
 * object and send it to gluetun's control server:
 *
 *   PUT /v1/vpn/settings
 *
 * Flow:
 *   1. authenticate and get a PIA token
 *   2. download the PIA server list
 *   3. pick a server (prefer the one currently used, if still available)
 *   4. generate an X25519 WireGuard keypair
 *   5. register the new public key with that server (/addKey)
 *   6. build the partial gluetun VPN settings patch
 */

const crypto = require('crypto');
const https = require('https');

const PIA_TOKEN_URL = 'https://www.privateinternetaccess.com/api/client/v2/token';
const PIA_SERVERS_URL = 'https://serverlist.piaservers.net/vpninfo/servers/v6';
const DEFAULT_TIMEOUT_MS = 15000;
const SERVER_LIST_TTL_MS = 60 * 60 * 1000;

// Cached PIA server list: { fetchedAt: number, data: object }
let serverListCache = null;

async function getToken({ user, pass, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  if (!user || !pass) {
    throw new Error('PIA token: missing username or password');
  }

  const res = await fetch(PIA_TOKEN_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: new URLSearchParams({ username: user, password: pass }).toString(),
    signal: AbortSignal.timeout(timeoutMs),
  });

  const text = await res.text();
  if (!res.ok) {
    throw new Error(`PIA token: HTTP ${res.status}: ${text.slice(0, 200).trim()}`);
  }

  let data;
  try {
    data = JSON.parse(text);
  } catch (err) {
    throw new Error(`PIA token: invalid JSON: ${err.message}`);
  }

  if (!data.token) {
    throw new Error('PIA token: no token returned (check username/password)');
  }
  return data.token;
}

async function getServerList({
  url = PIA_SERVERS_URL,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  force = false,
} = {}) {
  const now = Date.now();
  if (!force && serverListCache && now - serverListCache.fetchedAt < SERVER_LIST_TTL_MS) {
    return serverListCache.data;
  }

  const res = await fetch(url, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs),
  });

  const text = await res.text();
  if (!res.ok) {
    throw new Error(`PIA server list: HTTP ${res.status}: ${text.slice(0, 200).trim()}`);
  }

  // The response is a JSON document followed by a detached signature block.
  const jsonStart = text.indexOf('{');
  const jsonEnd = text.lastIndexOf('}');
  if (jsonStart === -1 || jsonEnd <= jsonStart) {
    throw new Error('PIA server list: no JSON object in response');
  }

  let data;
  try {
    data = JSON.parse(text.slice(jsonStart, jsonEnd + 1));
  } catch (err) {
    throw new Error(`PIA server list: invalid JSON: ${err.message}`);
  }

  if (!Array.isArray(data.regions)) {
    throw new Error('PIA server list: missing regions array');
  }

  serverListCache = { fetchedAt: now, data };
  return data;
}

function chooseServer(serverList, {
  region,
  currentEndpointIp,
  currentNames = [],
  preferSameServer = true,
} = {}) {
  if (!region) {
    throw new Error('PIA chooseServer: missing region');
  }

  const regions = serverList?.regions || [];
  const match = regions.find((r) => String(r.id).toLowerCase() === String(region).toLowerCase());
  if (!match) {
    const available = regions
      .map((r) => r.id)
      .filter(Boolean)
      .slice(0, 20)
      .join(', ');
    throw new Error(`PIA region "${region}" not found (available: ${available}...)`);
  }

  const wgServers = match.servers?.wg || [];
  if (wgServers.length === 0) {
    throw new Error(`PIA region "${region}" has no WireGuard servers`);
  }

  const base = {
    id: match.id,
    name: match.name,
    country: match.country,
    portForward: Boolean(match.port_forward),
  };

  if (preferSameServer) {
    const lowerNames = currentNames.map((n) => String(n).toLowerCase());
    const same = wgServers.find((s) => s.ip === currentEndpointIp)
      || wgServers.find((s) => lowerNames.includes(String(s.cn).toLowerCase()));
    if (same) {
      return { ...base, ip: same.ip, cn: same.cn };
    }
  }

  const first = wgServers[0];
  return { ...base, ip: first.ip, cn: first.cn };
}

function generateKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const privJwk = privateKey.export({ format: 'jwk' });

  const pubRaw = Buffer.from(pubJwk.x, 'base64url');
  const privRaw = Buffer.from(privJwk.d, 'base64url');

  if (pubRaw.length !== 32 || privRaw.length !== 32) {
    throw new Error('PIA keypair: unexpected key length');
  }

  return {
    publicKey: pubRaw.toString('base64'),
    privateKey: privRaw.toString('base64'),
  };
}

function addKey({
  server,
  token,
  publicKey,
  ca,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  return new Promise((resolve, reject) => {
    if (!server?.ip || !server?.cn) {
      return reject(new Error('PIA addKey: missing server ip/cn'));
    }
    if (!token) {
      return reject(new Error('PIA addKey: missing token'));
    }
    if (!publicKey) {
      return reject(new Error('PIA addKey: missing public key'));
    }
    if (!ca) {
      return reject(new Error('PIA addKey: missing PIA CA certificate'));
    }

    const query = new URLSearchParams({ pt: token, pubkey: publicKey }).toString();
    const req = https.request({
      host: server.ip,
      port: 1337,
      method: 'GET',
      path: `/addKey?${query}`,
      servername: server.cn,
      ca,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'gluetun-webui-pia-refresh',
      },
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode !== 200) {
          return reject(new Error(
            `PIA addKey: HTTP ${res.statusCode}: ${body.slice(0, 200).trim()}`,
          ));
        }

        let data;
        try {
          data = JSON.parse(body);
        } catch (err) {
          return reject(new Error(`PIA addKey: invalid JSON: ${err.message}`));
        }

        if (data.status !== 'OK') {
          const detail = data.message ? `: ${data.message}` : '';
          return reject(new Error(`PIA addKey: status ${JSON.stringify(data.status)}${detail}`));
        }
        if (!data.server_key || !data.peer_ip) {
          return reject(new Error('PIA addKey: response missing server_key/peer_ip'));
        }

        resolve({
          serverKey: data.server_key,
          peerIp: data.peer_ip,
          serverPort: data.server_port || 1337,
          dnsServers: data.dns_servers || [],
          raw: data,
        });
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error(`PIA addKey: timeout after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    req.end();
  });
}

function buildSettingsPatch({
  server,
  peerIp,
  privateKey,
  serverKey,
  serverPort = 1337,
}) {
  if (!server?.ip || !server?.cn) {
    throw new Error('PIA settings patch: missing server');
  }
  if (!peerIp) {
    throw new Error('PIA settings patch: missing peer IP');
  }
  if (!privateKey) {
    throw new Error('PIA settings patch: missing private key');
  }
  if (!serverKey) {
    throw new Error('PIA settings patch: missing server key');
  }

  return {
    wireguard: {
      private_key: privateKey,
      addresses: [`${peerIp}/32`],
    },
    provider: {
      server_selection: {
        names: [server.cn],
        wireguard: {
          endpoint_ip: server.ip,
          endpoint_port: Number(serverPort) || 1337,
          public_key: serverKey,
        },
      },
    },
  };
}

async function refreshPiaWireguard({
  user,
  pass,
  region = 'nl_amsterdam',
  currentSettings,
  preferSameServer = true,
  ca,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  logger = null,
} = {}) {
  if (!ca) {
    throw new Error('PIA refresh: missing PIA CA certificate');
  }
  const log = typeof logger === 'function' ? logger : () => {};

  log('pia: requesting token');
  const token = await getToken({ user, pass, timeoutMs });

  log('pia: fetching server list');
  const serverList = await getServerList({ timeoutMs });

  const selection = currentSettings?.provider?.server_selection || {};
  const wireguard = selection.wireguard || {};
  const server = chooseServer(serverList, {
    region,
    currentEndpointIp: wireguard.endpoint_ip,
    currentNames: Array.isArray(selection.names) ? selection.names : [],
    preferSameServer,
  });
  log(`pia: using ${server.cn} (${server.ip}) in ${server.id}`);

  const keypair = generateKeypair();
  log('pia: registering new WireGuard key');
  const added = await addKey({
    server,
    token,
    publicKey: keypair.publicKey,
    ca,
    timeoutMs,
  });

  const patch = buildSettingsPatch({
    server,
    peerIp: added.peerIp,
    privateKey: keypair.privateKey,
    serverKey: added.serverKey,
    serverPort: added.serverPort,
  });

  return { server, keypair, addKey: added, patch };
}

module.exports = {
  PIA_TOKEN_URL,
  PIA_SERVERS_URL,
  DEFAULT_TIMEOUT_MS,
  SERVER_LIST_TTL_MS,
  getToken,
  getServerList,
  chooseServer,
  generateKeypair,
  addKey,
  buildSettingsPatch,
  refreshPiaWireguard,
};
