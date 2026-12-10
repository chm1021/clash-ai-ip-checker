import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';

const DEFAULT_CONFIG_DIRS = [
  path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'io.github.clash-verge-rev.clash-verge-rev'),
  path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'clash-verge'),
];

/**
 * Discover active Mihomo named pipes on Windows.
 * Clash Verge Rev uses `verge-mihomo-sidecar-release-*` in sidecar mode,
 * and `verge-mihomo-production-*` in Service/TUN mode.
 */
function discoverMihomoPipes(configuredPipe = '') {
  const candidates = [];
  const add = (p) => {
    if (p && !candidates.includes(p)) candidates.push(p);
  };

  // 1. Scan active Windows pipes first (most accurate)
  try {
    const entries = fs.readdirSync('\\\\.\\pipe\\');
    for (const name of entries) {
      if (/^verge-mihomo/i.test(name) || /^mihomo/i.test(name)) {
        add(`\\\\.\\pipe\\${name}`);
      }
    }
  } catch {
    // Fallback if listing pipes fails
  }

  // 2. Include configured pipe and its production/sidecar variant
  if (configuredPipe) {
    add(configuredPipe);
    if (configuredPipe.includes('sidecar-release')) {
      add(configuredPipe.replace('sidecar-release', 'production'));
    } else if (configuredPipe.includes('production')) {
      add(configuredPipe.replace('production', 'sidecar-release'));
    }
  }
  add('\\\\.\\pipe\\verge-mihomo');

  return candidates;
}

/**
 * Parse key top-level values from clash-verge.yaml without external YAML libs.
 */
export function readClashVergeConfig() {
  let configDir = null;
  let configPath = null;

  for (const dir of DEFAULT_CONFIG_DIRS) {
    const candidate = path.join(dir, 'clash-verge.yaml');
    if (fs.existsSync(candidate)) {
      configDir = dir;
      configPath = candidate;
      break;
    }
  }

  if (!configPath) {
    throw new Error('未找到 Clash Verge 配置文件 (clash-verge.yaml)，请确认 Clash Verge 已安装并运行。');
  }

  const raw = fs.readFileSync(configPath, 'utf8');
  const getScalar = (key) => {
    const re = new RegExp(`^${key}:\\s*(.+?)\\s*$`, 'm');
    const m = raw.match(re);
    if (!m) return '';
    return m[1].replace(/^['"]|['"]$/g, '').trim();
  };

  const configuredPipe = getScalar('external-controller-pipe');
  const pipeCandidates = discoverMihomoPipes(configuredPipe);
  const externalController = getScalar('external-controller');
  const secret = getScalar('secret');
  const mixedPort = Number(getScalar('mixed-port')) || 7897;
  const mode = getScalar('mode') || 'rule';

  return {
    configDir,
    configPath,
    pipePath: pipeCandidates[0] || configuredPipe,
    pipeCandidates,
    externalController,
    secret,
    mixedPort,
    mode,
  };
}

function sendMihomoOnce(targetOpts, method, apiPath, secret, bodyObj = null, timeout = 8000) {
  return new Promise((resolve, reject) => {
    const headers = {
      Accept: 'application/json',
      Connection: 'close',
    };
    if (secret) {
      headers.Authorization = `Bearer ${secret}`;
    }
    let bodyStr = null;
    if (bodyObj !== null) {
      bodyStr = JSON.stringify(bodyObj);
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(bodyStr);
    }

    const req = http.request({
      ...targetOpts,
      method,
      path: apiPath,
      headers,
      agent: false,
      timeout,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        if (text) {
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
        }
        if (res.statusCode >= 200 && res.statusCode < 300) {
          resolve({ status: res.statusCode, data: json, raw: text });
        } else {
          const err = new Error(`Mihomo API ${method} ${apiPath} 失败 (${res.statusCode}): ${text}`);
          err.httpStatus = res.statusCode;
          reject(err);
        }
      });
    });

    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Mihomo API 请求超时')));
    if (bodyStr !== null) req.write(bodyStr);
    req.end();
  });
}

/**
 * Make a request to Mihomo REST API over Windows Named Pipe (auto-discovering active pipe)
 * or TCP external-controller.
 */
export async function mihomoRequest(cfg, method, apiPath, bodyObj = null, timeout = 8000) {
  const attempts = [];
  const pipes = cfg.activePipe
    ? [cfg.activePipe, ...(cfg.pipeCandidates || []).filter((p) => p !== cfg.activePipe)]
    : (cfg.pipeCandidates || (cfg.pipePath ? [cfg.pipePath] : []));

  for (const pipe of pipes) {
    attempts.push({ type: 'pipe', pipe, opts: { socketPath: pipe } });
  }
  if (cfg.externalController) {
    const [host, port] = cfg.externalController.split(':');
    attempts.push({
      type: 'tcp',
      opts: {
        host: host === '0.0.0.0' || host === '' ? '127.0.0.1' : host,
        port: Number(port) || 9097,
      },
    });
  }

  let lastErr = null;
  for (const attempt of attempts) {
    try {
      const res = await sendMihomoOnce(attempt.opts, method, apiPath, cfg.secret, bodyObj, timeout);
      if (attempt.type === 'pipe') {
        cfg.activePipe = attempt.pipe;
        cfg.pipePath = attempt.pipe;
      }
      return res;
    } catch (err) {
      // If Mihomo responded with an HTTP status (e.g. 400/401/404), don't retry other pipes unless 401
      if (err.httpStatus && err.httpStatus !== 401) {
        throw err;
      }
      // If 401 with secret, retry once without secret on same pipe (some Verge service pipes don't require secret)
      if (err.httpStatus === 401 && cfg.secret) {
        try {
          const resNoSecret = await sendMihomoOnce(attempt.opts, method, apiPath, '', bodyObj, timeout);
          cfg.secret = '';
          if (attempt.type === 'pipe') {
            cfg.activePipe = attempt.pipe;
            cfg.pipePath = attempt.pipe;
          }
          return resNoSecret;
        } catch (err2) {
          lastErr = err2;
          continue;
        }
      }
      lastErr = err;
    }
  }

  throw new Error(`连接 Clash Verge 内核失败（请确认 Clash Verge 正在运行）: ${lastErr?.message || '无可用控制通道'}`);
}

export async function getMihomoSnapshot(cfg) {
  const [proxiesRes, configsRes, rulesRes] = await Promise.all([
    mihomoRequest(cfg, 'GET', '/proxies'),
    mihomoRequest(cfg, 'GET', '/configs'),
    mihomoRequest(cfg, 'GET', '/rules'),
  ]);

  const proxies = proxiesRes.data?.proxies || {};
  const configs = configsRes.data || {};
  const rules = rulesRes.data?.rules || [];

  const matchRule = rules.find((r) => r.type === 'Match');
  const matchGroup = matchRule?.proxy || null;

  return {
    mode: configs.mode || cfg.mode,
    mixedPort: configs['mixed-port'] || cfg.mixedPort,
    ipv6: Boolean(configs.ipv6),
    proxies,
    rules,
    matchGroup,
    activePipe: cfg.activePipe || cfg.pipePath,
  };
}

/**
 * Resolve a proxy group chain down to the final leaf node name.
 */
export function resolveProxyChain(proxies, startName) {
  const chain = [];
  const visited = new Set();
  let current = startName;

  while (current && !visited.has(current)) {
    visited.add(current);
    chain.push(current);
    const entry = proxies[current];
    if (!entry || !entry.now) break;
    current = entry.now;
  }

  const leafName = chain[chain.length - 1] || startName;
  const leaf = proxies[leafName] || null;
  return {
    group: startName,
    chain,
    leafName,
    leafType: leaf?.type || 'Unknown',
    isDirect: leafName === 'DIRECT',
    isReject: leafName === 'REJECT',
  };
}

/**
 * Find the key groups to inspect (Ai+, Google, 手动选择, plus MATCH group if different).
 */
export function detectKeyGroups(proxies, matchGroup) {
  const groupNames = Object.keys(proxies).filter((name) => {
    const p = proxies[name];
    return p && Array.isArray(p.all) && name !== 'GLOBAL';
  });

  const findGroup = (patterns) => {
    for (const pat of patterns) {
      const hit = groupNames.find((n) => pat.test(n));
      if (hit) return hit;
    }
    return null;
  };

  const aiGroup = findGroup([/^Ai\+$/i, /openai|chatgpt|claude|\bai\b|🤖/i]);
  const googleGroup = findGroup([/^Google$/i, /google|gemini/i]);
  const manualGroup = findGroup([/^手动选择$/, /节点选择|手动|proxy|代理/i]);

  const selected = [];
  const addUnique = (name, role, kind) => {
    if (name && proxies[name] && !selected.some((s) => s.name === name)) {
      selected.push({ name, role, kind });
    }
  };

  addUnique(aiGroup, 'AI / ChatGPT / Claude', 'ai');
  addUnique(googleGroup, 'Google / Gemini / Antigravity', 'google');
  const matchFollowsManual = Boolean(matchGroup && manualGroup && proxies[matchGroup]?.now === manualGroup);
  addUnique(
    manualGroup,
    matchFollowsManual ? `默认主代理组 · 含兜底规则 (${matchGroup})` : '默认主代理组',
    'main',
  );
  if (matchGroup && matchGroup !== manualGroup && !matchFollowsManual) {
    addUnique(matchGroup, '兜底规则 (MATCH)', 'match');
  }

  const allLeafNodes = Object.keys(proxies).filter((name) => {
    const p = proxies[name];
    return p && !Array.isArray(p.all) && !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'].includes(name);
  });

  return {
    keyGroups: selected,
    aiGroup,
    googleGroup,
    manualGroup,
    allSelectableGroups: groupNames.filter((n) => proxies[n].type === 'Selector'),
    allLeafNodes,
  };
}

/**
 * Send an HTTP/HTTPS request strictly through Clash Verge's local HTTP proxy port (fresh connection, no pooling).
 */
export function proxyFetch(targetUrl, {
  proxyHost = '127.0.0.1',
  proxyPort = 7897,
  timeout = 12000,
  headers = {},
  method = 'GET',
  followRedirects = false,
  maxRedirects = 3,
} = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const resolveOnce = (val) => {
      if (!settled) {
        settled = true;
        resolve(val);
      }
    };
    const rejectOnce = (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    const start = Date.now();
    const url = new URL(targetUrl);
    const isHttps = url.protocol === 'https:';
    const port = Number(url.port) || (isHttps ? 443 : 80);

    const commonHeaders = {
      Host: url.host,
      'User-Agent': 'clash-ai-ip-checker/1.0 (+local-tool)',
      Accept: 'application/json,text/plain,text/html,*/*',
      'Accept-Language': 'en-US,en;q=0.9',
      Connection: 'close',
      ...headers,
    };

    const handleResponse = (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('error', rejectOnce);
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        const elapsedMs = Date.now() - start;
        if (followRedirects && maxRedirects > 0 && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          const nextUrl = new URL(res.headers.location, targetUrl).toString();
          proxyFetch(nextUrl, {
            proxyHost,
            proxyPort,
            timeout,
            headers,
            method,
            followRedirects,
            maxRedirects: maxRedirects - 1,
          })
            .then(resolveOnce)
            .catch(rejectOnce);
          return;
        }
        resolveOnce({
          status: res.statusCode,
          headers: res.headers,
          body,
          elapsedMs,
          finalUrl: targetUrl,
        });
      });
    };

    if (!isHttps) {
      const req = http.request({
        host: proxyHost,
        port: proxyPort,
        method,
        path: targetUrl,
        headers: commonHeaders,
        agent: false,
        timeout,
        maxHeaderSize: 65536,
      }, handleResponse);
      req.on('error', rejectOnce);
      req.on('timeout', () => {
        req.destroy();
        rejectOnce(new Error(`请求超时 (${timeout}ms)`));
      });
      req.end();
      return;
    }

    const connectReq = http.request({
      host: proxyHost,
      port: proxyPort,
      method: 'CONNECT',
      path: `${url.hostname}:${port}`,
      headers: { Host: `${url.hostname}:${port}` },
      agent: false,
      timeout,
    });

    connectReq.on('connect', (res, socket) => {
      socket.on('error', (err) => rejectOnce(err));
      if (res.statusCode !== 200) {
        socket.destroy();
        rejectOnce(new Error(`代理 CONNECT 失败: HTTP ${res.statusCode}`));
        return;
      }

      const tlsOpts = {
        socket,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        ALPNProtocols: ['http/1.1'],
      };
      if (!net.isIP(url.hostname)) tlsOpts.servername = url.hostname;
      const tlsSocket = tls.connect(tlsOpts);

      tlsSocket.on('error', (err) => {
        socket.destroy();
        rejectOnce(err);
      });

      const singleSocketAgent = new http.Agent({ keepAlive: false });
      singleSocketAgent.createConnection = () => tlsSocket;

      const req = http.request({
        agent: singleSocketAgent,
        hostname: url.hostname,
        port,
        path: url.pathname + url.search,
        method,
        headers: commonHeaders,
        timeout,
        maxHeaderSize: 65536,
      }, handleResponse);

      req.on('error', (err) => {
        tlsSocket.destroy();
        rejectOnce(err);
      });
      req.on('timeout', () => {
        req.destroy();
        tlsSocket.destroy();
        rejectOnce(new Error(`HTTPS 请求超时 (${timeout}ms)`));
      });
      req.end();
    });

    connectReq.on('error', rejectOnce);
    connectReq.on('timeout', () => {
      connectReq.destroy();
      rejectOnce(new Error(`代理连接超时 (${timeout}ms)`));
    });
    connectReq.end();
  });
}

/**
 * Open an HTTP CONNECT tunnel AND complete the TLS handshake through Clash's local proxy port.
 * Waiting for `secureConnect` (~150-400ms) guarantees that Mihomo (even with `sniffer: enable: true`
 * and lazy dialing) has already sniffed SNI, routed the connection through the currently selected
 * outbound node, and pinned that connection permanently — so the caller can immediately release
 * the MATCH switch lock and run HTTP + ipok.io + ip-api concurrently across workers!
 */
export function openPinnedTlsTunnel(hostname, port = 443, {
  proxyHost = '127.0.0.1',
  proxyPort = 7897,
  timeout = 6000,
} = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const resolveOnce = (v) => { if (!settled) { settled = true; resolve(v); } };
    const rejectOnce = (e) => { if (!settled) { settled = true; reject(e); } };

    const connectReq = http.request({
      host: proxyHost,
      port: proxyPort,
      method: 'CONNECT',
      path: `${hostname}:${port}`,
      headers: { Host: `${hostname}:${port}` },
      agent: false,
      timeout,
    });

    connectReq.on('connect', (res, socket) => {
      socket.on('error', (err) => rejectOnce(err));
      if (res.statusCode !== 200) {
        socket.destroy();
        rejectOnce(new Error(`代理 CONNECT 失败: HTTP ${res.statusCode}`));
        return;
      }

      const tlsOpts = {
        socket,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        ALPNProtocols: ['http/1.1'],
      };
      if (!net.isIP(hostname)) {
        tlsOpts.servername = hostname;
      } else {
        tlsOpts.checkServerIdentity = (_host, cert) => tls.checkServerIdentity(hostname, cert);
      }

      const tlsSocket = tls.connect(tlsOpts);
      const timer = setTimeout(() => {
        tlsSocket.destroy();
        socket.destroy();
        rejectOnce(new Error(`TLS 握手超时 (${timeout}ms)`));
      }, timeout);

      tlsSocket.once('error', (err) => {
        clearTimeout(timer);
        socket.destroy();
        rejectOnce(err);
      });

      tlsSocket.once('secureConnect', () => {
        clearTimeout(timer);
        resolveOnce(tlsSocket);
      });
    });

    connectReq.on('error', rejectOnce);
    connectReq.on('timeout', () => {
      connectReq.destroy();
      rejectOnce(new Error(`代理连接超时 (${timeout}ms)`));
    });
    connectReq.end();
  });
}

/**
 * Perform an HTTPS request over an already-handshaked TLSSocket.
 */
export function httpsFetchOnTlsSocket(tlsSocket, targetUrl, {
  timeout = 8000,
  headers = {},
  method = 'GET',
} = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const resolveOnce = (v) => { if (!settled) { settled = true; resolve(v); } };
    const rejectOnce = (e) => { if (!settled) { settled = true; reject(e); } };

    const start = Date.now();
    const url = new URL(targetUrl);
    const port = Number(url.port) || 443;

    tlsSocket.on('error', (err) => rejectOnce(err));

    const singleSocketAgent = new http.Agent({ keepAlive: false });
    singleSocketAgent.createConnection = () => tlsSocket;

    const req = http.request({
      agent: singleSocketAgent,
      hostname: url.hostname,
      port,
      path: url.pathname + url.search,
      method,
      headers: {
        Host: url.host,
        'User-Agent': 'clash-ai-ip-checker/1.0 (+local-tool)',
        Accept: 'application/json,text/plain,*/*',
        Connection: 'close',
        ...headers,
      },
      timeout,
      maxHeaderSize: 65536,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('error', rejectOnce);
      res.on('end', () => {
        resolveOnce({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
          elapsedMs: Date.now() - start,
        });
      });
    });

    req.on('error', (err) => {
      tlsSocket.destroy();
      rejectOnce(err);
    });
    req.on('timeout', () => {
      req.destroy();
      tlsSocket.destroy();
      rejectOnce(new Error(`HTTPS 请求超时 (${timeout}ms)`));
    });
    req.end();
  });
}

// Simple async mutex to serialize temporary matchGroup switching
let switchLock = Promise.resolve();
function withSwitchLock(fn) {
  const prev = switchLock;
  let release;
  switchLock = new Promise((r) => { release = r; });
  return prev.then(fn).finally(() => release());
}

/**
 * Temporarily point the MATCH fallback group (e.g. 漏网之鱼) to `targetProxyName`,
 * run `fn()`, and ALWAYS restore the previous selection immediately.
 */
export async function withTemporaryMatchProxy(cfg, matchGroup, targetProxyName, fn) {
  return withSwitchLock(async () => {
    const infoRes = await mihomoRequest(cfg, 'GET', `/proxies/${encodeURIComponent(matchGroup)}`);
    const originalNow = infoRes.data?.now;
    const allowed = infoRes.data?.all || [];

    if (!originalNow) {
      throw new Error(`无法读取兜底分组 ${matchGroup} 当前状态`);
    }

    if (originalNow === targetProxyName) {
      return await fn();
    }

    if (!allowed.includes(targetProxyName)) {
      throw new Error(`兜底分组 ${matchGroup} 不包含目标节点: ${targetProxyName}`);
    }

    await mihomoRequest(cfg, 'PUT', `/proxies/${encodeURIComponent(matchGroup)}`, { name: targetProxyName });
    try {
      return await fn();
    } finally {
      try {
        await mihomoRequest(cfg, 'PUT', `/proxies/${encodeURIComponent(matchGroup)}`, { name: originalNow });
      } catch (restoreErr) {
        console.error(`[警告] 恢复分组 ${matchGroup} -> ${originalNow} 失败:`, restoreErr.message);
      }
    }
  });
}
