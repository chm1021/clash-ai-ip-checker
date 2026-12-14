import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  readClashVergeConfig,
  getMihomoSnapshot,
  mihomoRequest,
  resolveProxyChain,
  detectKeyGroups,
  proxyFetch,
  openPinnedTlsTunnel,
  httpsFetchOnTlsSocket,
  withTemporaryMatchProxy,
} from './clash.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CACHE_DIR = path.join(__dirname, '..', 'cache');
const CACHE_FILE = path.join(CACHE_DIR, 'ip-cache.json');
const CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const CACHE_SCHEMA_VERSION = 2;

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const HONEST_UA = 'clash-ai-ip-checker/2.0 (+local-tool)';

// Regions where OpenAI / Claude / Gemini are commonly restricted or blocked
const AI_BLOCKED_COUNTRIES = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'CU', 'SY', 'VE', 'AF']);

const DNSBL_ZONES = [
  { id: 'spamhaus', name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org' },
  { id: 'barracuda', name: 'Barracuda', zone: 'b.barracudacentral.org' },
  { id: 'spamcop', name: 'SpamCop', zone: 'bl.spamcop.net' },
  { id: 'sorbs', name: 'SORBS', zone: 'dnsbl.sorbs.net' },
];

const COUNTRY_NAME_TO_ISO2 = (() => {
  const map = new Map();
  try {
    const dn = new Intl.DisplayNames(['en'], { type: 'region' });
    for (let a = 65; a <= 90; a += 1) {
      for (let b = 65; b <= 90; b += 1) {
        const code = String.fromCharCode(a, b);
        const name = dn.of(code);
        if (name && name !== code) map.set(name.toLowerCase(), code);
      }
    }
  } catch {
    // Ignore on restricted ICU builds
  }
  const aliases = {
    'united states': 'US',
    'united states of america': 'US',
    'south korea': 'KR',
    'korea, republic of': 'KR',
    'taiwan': 'TW',
    'taiwan, province of china': 'TW',
    'hong kong': 'HK',
    'macao': 'MO',
    'macau': 'MO',
    'united kingdom': 'GB',
    'russia': 'RU',
    'russian federation': 'RU',
    'vietnam': 'VN',
    'viet nam': 'VN',
  };
  for (const [k, v] of Object.entries(aliases)) map.set(k, v);
  return map;
})();

function normalizeCountryCode(val) {
  const raw = String(val || '').trim();
  if (!raw) return null;
  if (/^[A-Za-z]{2}$/.test(raw)) return raw.toUpperCase();
  return COUNTRY_NAME_TO_ISO2.get(raw.toLowerCase()) || null;
}

let memoryCache = null;
const inFlightPurity = new Map();

function ensureCacheLoaded() {
  if (memoryCache !== null) return memoryCache;
  memoryCache = {};
  try {
    if (fs.existsSync(CACHE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        memoryCache = parsed.entries || {};
      }
    }
  } catch {
    memoryCache = {};
  }
  return memoryCache;
}

function saveCache() {
  try {
    fs.mkdirSync(CACHE_DIR, { recursive: true });
    fs.writeFileSync(CACHE_FILE, JSON.stringify({
      schemaVersion: CACHE_SCHEMA_VERSION,
      updatedAt: Date.now(),
      entries: memoryCache || {},
    }, null, 2), 'utf8');
  } catch {
    // Non-fatal
  }
}

export function getCacheStats() {
  const cache = ensureCacheLoaded();
  const now = Date.now();
  let validCount = 0;
  for (const key of Object.keys(cache)) {
    if (cache[key] && cache[key].schemaVersion === CACHE_SCHEMA_VERSION && now - cache[key].cachedAt < CACHE_TTL_MS) {
      validCount += 1;
    }
  }
  return {
    validCount,
    ttlMinutes: Math.round(CACHE_TTL_MS / 60000),
    engineLabel: '6 源综合纯净度检测',
  };
}

export function clearCache() {
  memoryCache = {};
  saveCache();
  return { cleared: true };
}

function parseCfTrace(text) {
  const out = {};
  for (const line of String(text || '').split(/\r?\n/)) {
    const idx = line.indexOf('=');
    if (idx > 0) {
      out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return out;
}

function isIPv4(ip) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(String(ip || '').trim());
}

function isIPv6(ip) {
  return String(ip || '').includes(':');
}

function friendlyNetError(err) {
  const msg = String(err?.message || err || '未知网络错误');
  if (/disconnected before secure TLS/i.test(msg) || /ECONNRESET/i.test(msg)) {
    return '节点 TLS 握手被断开（该节点当前可能丢包/拥塞或 Vision 链路不稳定，建议切换普通版或换节点重试）';
  }
  if (/EPROTO|SSL|TLS/i.test(msg)) {
    return '节点 TLS 握手异常（链路抖动或协议异常，可稍后重试或切换节点）';
  }
  if (/超时|timeout/i.test(msg)) {
    return `连接超时（节点响应过慢）`;
  }
  return msg;
}

async function proxyFetchRetry(targetUrl, opts = {}, retries = 1) {
  let lastErr;
  for (let i = 0; i <= retries; i += 1) {
    try {
      return await proxyFetch(targetUrl, opts);
    } catch (err) {
      lastErr = err;
      if (i < retries) {
        await new Promise((r) => setTimeout(r, 250));
      }
    }
  }
  throw lastErr;
}

/**
 * Detect egress IPv4 (+ IPPure data) and optional IPv6 via current MATCH route.
 */
async function detectEgressViaCurrentMatch(proxyPort) {
  let ipv4 = null;
  let ippure = null;
  let ipv4Error = null;

  // Run IPPure (IPv4 + fraudScore) and quick IPv6 check in parallel
  const ipv6Promise = (async () => {
    try {
      const res = await proxyFetch('https://api6.ipify.org?format=json', {
        proxyPort,
        timeout: 2500,
        headers: { 'User-Agent': HONEST_UA },
      });
      if (res.status === 200) {
        const json = JSON.parse(res.body);
        if (json?.ip && isIPv6(json.ip)) return json.ip;
      }
    } catch {
      // No IPv6 egress
    }
    return null;
  })();

  // 1. Try IPPure first (gives IP + fraudScore + isResidential + isBroadcast in one request)
  try {
    const res = await proxyFetchRetry('https://my.ippure.com/v1/info', {
      proxyPort,
      timeout: 8000,
      headers: { 'User-Agent': HONEST_UA },
    }, 1);
    if (res.status === 200) {
      const json = JSON.parse(res.body);
      if (json && json.ip) {
        ippure = {
          ip: json.ip,
          asn: json.asn ? `AS${json.asn}` : null,
          asOrganization: json.asOrganization || null,
          country: json.country || null,
          countryCode: json.countryCode || null,
          region: json.region || null,
          city: json.city || null,
          timezone: json.timezone || null,
          fraudScore: typeof json.fraudScore === 'number' ? json.fraudScore : null,
          isResidential: typeof json.isResidential === 'boolean' ? json.isResidential : null,
          isBroadcast: typeof json.isBroadcast === 'boolean' ? json.isBroadcast : null,
          elapsedMs: res.elapsedMs,
        };
        if (isIPv4(json.ip)) ipv4 = json.ip;
      }
    }
  } catch (err) {
    ipv4Error = err.message;
  }

  // 2. Fallback to ipv4.icanhazip.com (Cloudflare IPv4 echo, hits MATCH, not in ProxyGFWlist)
  if (!ipv4) {
    try {
      const res = await proxyFetch('https://ipv4.icanhazip.com/', {
        proxyPort,
        timeout: 7000,
        headers: { 'User-Agent': HONEST_UA },
      });
      if (res.status === 200) {
        const ip = res.body.trim();
        if (isIPv4(ip)) ipv4 = ip;
      }
    } catch (err) {
      ipv4Error = err.message;
    }
  }

  // 3. Second fallback: 1.1.1.1 Cloudflare trace (raw IP hits MATCH, not PROXY rules)
  if (!ipv4) {
    try {
      const res = await proxyFetch('https://1.1.1.1/cdn-cgi/trace', {
        proxyPort,
        timeout: 7000,
        headers: { 'User-Agent': HONEST_UA },
      });
      if (res.status === 200) {
        const trace = parseCfTrace(res.body);
        if (trace.ip && isIPv4(trace.ip)) ipv4 = trace.ip;
      }
    } catch (err) {
      ipv4Error = err.message;
    }
  }

  let ipv6 = await ipv6Promise;
  if (!ipv6 && ippure?.ip && isIPv6(ippure.ip)) {
    ipv6 = ippure.ip;
  }

  return { ipv4, ipv6, ippure, error: ipv4 ? null : (ipv4Error || '无法获取出口 IP') };
}

/**
 * Check 4 major IPv4 DNSBL blacklists in parallel via DoH (AliDNS with doh.pub fallback).
 * Filters out Spamhaus resolver-block error codes (127.255.255.*) to avoid false positives.
 */
async function checkDnsbl(ipv4, { proxyPort } = {}) {
  if (!isIPv4(ipv4)) {
    return { ok: false, skipped: true, total: 0, checked: 0, listed: [], zones: [] };
  }
  const reversed = ipv4.trim().split('.').reverse().join('.');

  const queryOne = async ({ id, name, zone }) => {
    const qname = `${reversed}.${zone}`;
    const endpoints = [
      `https://dns.alidns.com/resolve?name=${encodeURIComponent(qname)}&type=A`,
      `https://doh.pub/resolve?name=${encodeURIComponent(qname)}&type=A`,
    ];
    let lastErr = null;
    for (const url of endpoints) {
      try {
        const res = await proxyFetch(url, {
          proxyPort,
          timeout: 6000,
          headers: { 'User-Agent': HONEST_UA },
        });
        if (res.status !== 200) {
          lastErr = `HTTP ${res.status}`;
          continue;
        }
        const json = JSON.parse(res.body);
        if (json?.Status === 3) {
          return { id, name, zone, ok: true, listed: false, elapsedMs: res.elapsedMs, note: '未命中' };
        }
        if (json?.Status === 0) {
          const answers = (json.Answer || [])
            .filter((a) => a && a.type === 1 && typeof a.data === 'string')
            .map((a) => a.data.trim());
          // Spamhaus returns 127.255.255.252/254/255 when queried via blocked public resolvers
          const isResolverBlocked = answers.length > 0 && answers.every((a) => a.startsWith('127.255.255.'));
          if (isResolverBlocked) {
            return { id, name, zone, ok: false, listed: false, elapsedMs: res.elapsedMs, note: '公共DNS受限跳过' };
          }
          const realHits = answers.filter((a) => a.startsWith('127.'));
          return {
            id,
            name,
            zone,
            ok: true,
            listed: realHits.length > 0,
            codes: realHits,
            elapsedMs: res.elapsedMs,
            note: realHits.length > 0 ? `命中 (${realHits.join(', ')})` : '未命中',
          };
        }
        lastErr = `DNS Status ${json?.Status}`;
      } catch (err) {
        lastErr = err.message;
      }
    }
    return { id, name, zone, ok: false, listed: false, note: lastErr || '查询失败' };
  };

  const zones = await Promise.all(DNSBL_ZONES.map(queryOne));
  const checkedZones = zones.filter((z) => z.ok);
  const listed = checkedZones.filter((z) => z.listed).map((z) => z.name);

  return {
    ok: checkedZones.length > 0,
    total: DNSBL_ZONES.length,
    checked: checkedZones.length,
    listed,
    zones,
  };
}

/**
 * Query proxycheck.io v2 for IPv4 or IPv6 reputation, ASN, country, proxy flag, and risk score (0-100).
 */
async function fetchProxyCheck(ip, { proxyPort } = {}) {
  try {
    const res = await proxyFetch(
      `https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=1&asn=1&risk=1`,
      { proxyPort, timeout: 9000, headers: { 'User-Agent': HONEST_UA } },
    );
    if (res.status !== 200) {
      return { ok: false, error: `HTTP ${res.status}` };
    }
    const json = JSON.parse(res.body);
    if (json?.status !== 'ok' && json?.status !== 'warning') {
      return { ok: false, error: json?.message || `status=${json?.status || 'unknown'}` };
    }
    const info = json[ip];
    if (!info || typeof info !== 'object') {
      return { ok: false, error: '返回中缺少目标 IP 数据' };
    }
    return {
      ok: true,
      elapsedMs: res.elapsedMs,
      data: {
        ip,
        asn: info.asn || null,
        provider: info.provider || info.organisation || null,
        country: info.country || null,
        countryCode: normalizeCountryCode(info.isocode || info.country),
        region: info.region || null,
        city: info.city || null,
        timezone: info.timezone || null,
        proxy: String(info.proxy || '').toLowerCase() === 'yes',
        type: info.type || null,
        risk: typeof info.risk === 'number' ? info.risk : null,
      },
    };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

/**
 * Fetch multi-source IP purity intelligence for a specific IP (30-min local cache + in-flight dedup).
 * Sources:
 *  - ip-api.com (Geo, ASN, proxy, hosting)
 *  - proxycheck.io (Geo, ASN, proxy/VPN, type, risk 0-100)
 *  - ipinfo.io (Geo, hostname, ASN/org) [full mode]
 *  - api.ipapi.is (Geo, ASN, bogon, abuser/proxy/datacenter flags when available) [full mode]
 *  - 4x DNSBL (Spamhaus ZEN, Barracuda, SpamCop, SORBS via DoH) [full mode, when includeDnsbl=true]
 */
async function fetchIpPurity(ip, { proxyPort, forceRefresh = false, includeDnsbl = true, fast = false } = {}) {
  if (!ip) return null;
  const cache = ensureCacheLoaded();
  const cached = cache[ip];

  if (!forceRefresh && cached && cached.schemaVersion === CACHE_SCHEMA_VERSION && (Date.now() - cached.cachedAt < CACHE_TTL_MS)) {
    const hasWantedFull = fast || (cached.mode === 'full');
    const hasWantedDnsbl = !includeDnsbl || fast || Boolean(cached.dnsbl && !cached.dnsbl.skipped);
    if (hasWantedFull && hasWantedDnsbl) {
      return {
        ...cached,
        fromCache: true,
        cacheAgeMinutes: Math.max(0, Math.round((Date.now() - cached.cachedAt) / 60000)),
      };
    }
  }

  const dedupKey = `${ip}|${fast ? 'fast' : 'full'}|${includeDnsbl ? 'bl1' : 'bl0'}`;
  if (!forceRefresh && inFlightPurity.has(dedupKey)) {
    return await inFlightPurity.get(dedupKey);
  }

  const promise = (async () => {
    const ipApiPromise = (async () => {
      try {
        const res = await proxyFetch(
          `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,country,countryCode,regionName,city,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query`,
          { proxyPort, timeout: 9000, headers: { 'User-Agent': HONEST_UA } },
        );
        if (res.status === 429) {
          return { ok: false, rateLimited: true, error: 'ip-api.com 触发限流 (HTTP 429)' };
        }
        const json = JSON.parse(res.body);
        if (json?.status === 'success') {
          return {
            ok: true,
            elapsedMs: res.elapsedMs,
            data: {
              ...json,
              countryCode: normalizeCountryCode(json.countryCode || json.country),
            },
          };
        }
        return { ok: false, error: json?.message || `HTTP ${res.status}` };
      } catch (err) {
        return { ok: false, error: err.message };
      }
    })();

    const proxyCheckPromise = fetchProxyCheck(ip, { proxyPort });

    const ipinfoPromise = fast
      ? Promise.resolve({ ok: false, skipped: true, error: '快速模式跳过' })
      : (async () => {
          try {
            const res = await proxyFetch(
              `https://ipinfo.io/${encodeURIComponent(ip)}/json`,
              { proxyPort, timeout: 9000, headers: { 'User-Agent': HONEST_UA } },
            );
            if (res.status !== 200) {
              return { ok: false, error: `HTTP ${res.status}` };
            }
            const json = JSON.parse(res.body);
            const orgStr = String(json?.org || '').trim();
            const asnMatch = orgStr.match(/^(AS\d+)\s*(.*)$/i);
            return {
              ok: true,
              elapsedMs: res.elapsedMs,
              data: {
                ip: json.ip || ip,
                hostname: json.hostname || null,
                countryCode: normalizeCountryCode(json.country),
                region: json.region || null,
                city: json.city || null,
                timezone: json.timezone || null,
                asn: asnMatch ? asnMatch[1].toUpperCase() : null,
                org: asnMatch ? (asnMatch[2] || orgStr) : (orgStr || null),
              },
            };
          } catch (err) {
            return { ok: false, error: err.message };
          }
        })();

    const ipapiIsPromise = fast
      ? Promise.resolve({ ok: false, skipped: true, error: '快速模式跳过' })
      : (async () => {
          try {
            const res = await proxyFetch(
              `https://api.ipapi.is/?q=${encodeURIComponent(ip)}`,
              { proxyPort, timeout: 9000, headers: { 'User-Agent': HONEST_UA } },
            );
            if (res.status !== 200) {
              return { ok: false, error: `HTTP ${res.status}` };
            }
            const json = JSON.parse(res.body);
            const rawCountry = json?.location?.country_code || json?.country_code || json?.country || null;
            const asnRaw = typeof json?.asn === 'string'
              ? json.asn.split(/\s+/)[0]
              : (json?.asn?.asn ? `AS${json.asn.asn}` : null);
            const companyName = typeof json?.company === 'string'
              ? json.company
              : (json?.company?.name || null);
            const companyType = typeof json?.company === 'object' ? (json?.company?.type || null) : null;
            const asnType = typeof json?.asn === 'object' ? (json?.asn?.type || null) : null;
            return {
              ok: true,
              elapsedMs: res.elapsedMs,
              data: {
                ip: json.ip || ip,
                hostname: json.hostname || null,
                country: json?.location?.country || json?.country || null,
                countryCode: normalizeCountryCode(rawCountry),
                region: json?.location?.state || json?.region || null,
                city: json?.location?.city || json?.city || null,
                asn: asnRaw,
                company: companyName,
                companyType,
                asnType,
                isBogon: Boolean(json.is_bogon),
                isDatacenter: typeof json.is_datacenter === 'boolean' ? json.is_datacenter : null,
                isProxy: typeof json.is_proxy === 'boolean' ? json.is_proxy : null,
                isVpn: typeof json.is_vpn === 'boolean' ? json.is_vpn : null,
                isTor: typeof json.is_tor === 'boolean' ? json.is_tor : null,
                isAbuser: typeof json.is_abuser === 'boolean' ? json.is_abuser : null,
              },
            };
          } catch (err) {
            return { ok: false, error: err.message };
          }
        })();

    const dnsblPromise = (!fast && includeDnsbl && isIPv4(ip))
      ? checkDnsbl(ip, { proxyPort })
      : Promise.resolve({ ok: false, skipped: true, total: DNSBL_ZONES.length, checked: 0, listed: [], zones: [] });

    const [ipApi, proxyCheck, ipinfo, ipapiIs, dnsbl] = await Promise.all([
      ipApiPromise,
      proxyCheckPromise,
      ipinfoPromise,
      ipapiIsPromise,
      dnsblPromise,
    ]);

    const entry = {
      schemaVersion: CACHE_SCHEMA_VERSION,
      mode: fast ? 'fast' : 'full',
      ip,
      cachedAt: Date.now(),
      ipApi,
      proxyCheck,
      ipinfo,
      ipapiIs,
      dnsbl,
    };

    cache[ip] = entry;
    saveCache();

    return {
      ...entry,
      fromCache: false,
      cacheAgeMinutes: 0,
    };
  })();

  inFlightPurity.set(dedupKey, promise);
  try {
    return await promise;
  } finally {
    inFlightPurity.delete(dedupKey);
  }
}

/**
 * Live probes routed NATURALLY through the user's current Ai+ rules (no group switching).
 */
async function probeAiServices(proxyPort) {
  const [chatgptTrace, chatgptWeb, openaiApi, claudeTrace, claudePage, anthropicApi] = await Promise.all([
    // 1. ChatGPT Cloudflare trace (shows exact exit IP & country seen by ChatGPT)
    (async () => {
      try {
        const res = await proxyFetch('https://chatgpt.com/cdn-cgi/trace', {
          proxyPort,
          timeout: 9000,
          headers: { 'User-Agent': BROWSER_UA },
        });
        const t = parseCfTrace(res.body);
        const blocked = res.status === 403 || AI_BLOCKED_COUNTRIES.has(t.loc);
        return {
          name: 'ChatGPT / CF Trace',
          ok: res.status === 200 && !AI_BLOCKED_COUNTRIES.has(t.loc),
          status: res.status,
          elapsedMs: res.elapsedMs,
          ip: t.ip || null,
          loc: t.loc || null,
          colo: t.colo || null,
          detail: res.status === 200
            ? `CF 识别地区: ${t.loc || '?'} (节点 ${t.colo || '?'}) · 出口 ${t.ip || '?'}`
            : `HTTP ${res.status}`,
          blocked,
        };
      } catch (err) {
        return { name: 'ChatGPT / CF Trace', ok: false, error: err.message, detail: err.message };
      }
    })(),

    // 2. ChatGPT homepage reachability
    (async () => {
      try {
        const res = await proxyFetch('https://chatgpt.com/', {
          proxyPort,
          timeout: 9000,
          headers: { 'User-Agent': BROWSER_UA },
        });
        const cfChallenge = res.status === 403 && /cloudflare|cf-mitigated/i.test(JSON.stringify(res.headers) + res.body);
        const regionBlocked = res.status === 403 && /unsupported|country|not available/i.test(res.body);
        return {
          name: 'ChatGPT 网页',
          ok: res.status === 200 || (res.status >= 300 && res.status < 400),
          status: res.status,
          elapsedMs: res.elapsedMs,
          blocked: regionBlocked,
          cfClientChallenge: cfChallenge && !regionBlocked,
          detail: res.status === 200
            ? '直接放行 (HTTP 200)'
            : regionBlocked
              ? '地区/IP 被拦截 (HTTP 403)'
              : cfChallenge
                ? '非浏览器请求触发 CF 盾 (403)'
                : `HTTP ${res.status}`,
        };
      } catch (err) {
        return { name: 'ChatGPT 网页', ok: false, error: err.message, detail: err.message };
      }
    })(),

    // 3. OpenAI API reachability (401 = allowed, 403 = IP/region blocked)
    (async () => {
      try {
        const res = await proxyFetch('https://api.openai.com/v1/models', {
          proxyPort,
          timeout: 9000,
          headers: { 'User-Agent': HONEST_UA },
        });
        const isAllowed = res.status === 401;
        const isRegionBlocked = res.status === 403 && /unsupported_country|region|territory|blocked/i.test(res.body);
        return {
          name: 'OpenAI API',
          ok: isAllowed,
          status: res.status,
          elapsedMs: res.elapsedMs,
          blocked: res.status === 403,
          detail: isAllowed
            ? 'IP 放行 (HTTP 401 正常鉴权响应)'
            : isRegionBlocked
              ? '地区/IP 被 OpenAI 拒绝 (HTTP 403)'
              : `HTTP ${res.status}`,
        };
      } catch (err) {
        return { name: 'OpenAI API', ok: false, error: err.message, detail: err.message };
      }
    })(),

    // 4. Claude Cloudflare trace
    (async () => {
      try {
        const res = await proxyFetch('https://claude.ai/cdn-cgi/trace', {
          proxyPort,
          timeout: 9000,
          headers: { 'User-Agent': BROWSER_UA },
        });
        const t = parseCfTrace(res.body);
        return {
          name: 'Claude 入口',
          ok: res.status === 200 && !AI_BLOCKED_COUNTRIES.has(t.loc),
          status: res.status,
          elapsedMs: res.elapsedMs,
          ip: t.ip || null,
          loc: t.loc || null,
          colo: t.colo || null,
          blocked: res.status === 403 || AI_BLOCKED_COUNTRIES.has(t.loc),
          detail: res.status === 200
            ? `CF 识别地区: ${t.loc || '?'} (节点 ${t.colo || '?'}) · 出口 ${t.ip || '?'}`
            : `HTTP ${res.status}`,
        };
      } catch (err) {
        return { name: 'Claude 入口', ok: false, error: err.message, detail: err.message };
      }
    })(),

    // 5. Claude homepage region/WAF check
    (async () => {
      try {
        const res = await proxyFetch('https://claude.ai/login', {
          proxyPort,
          timeout: 9000,
          headers: { 'User-Agent': BROWSER_UA },
        });
        const locHeader = res.headers.location || '';
        const unsupported = /unsupported|unavailable|country/i.test(locHeader) || /App unavailable/i.test(res.body);
        const cfChallenge = res.status === 403 && /cloudflare|cf-mitigated/i.test(JSON.stringify(res.headers) + res.body);
        return {
          name: 'Claude 页面风控',
          ok: !unsupported && (res.status === 200 || (res.status >= 300 && res.status < 400)),
          status: res.status,
          elapsedMs: res.elapsedMs,
          blocked: unsupported,
          cfClientChallenge: cfChallenge,
          detail: unsupported
            ? '提示地区不可用'
            : cfChallenge
              ? '非浏览器请求触发 CF 盾 (403，浏览器访问请结合地区和纯净度判断)'
              : `可达 (HTTP ${res.status})`,
        };
      } catch (err) {
        return { name: 'Claude 页面风控', ok: false, error: err.message, detail: err.message };
      }
    })(),

    // 6. Anthropic API reachability (405 Method Not Allowed or 401 = IP allowed; 403 = blocked)
    (async () => {
      try {
        const res = await proxyFetch('https://api.anthropic.com/v1/messages', {
          proxyPort,
          timeout: 9000,
          headers: { 'User-Agent': HONEST_UA },
        });
        const isAllowed = res.status === 405 || res.status === 401 || res.status === 400;
        return {
          name: 'Anthropic API',
          ok: isAllowed,
          status: res.status,
          elapsedMs: res.elapsedMs,
          blocked: res.status === 403,
          detail: isAllowed
            ? `IP 放行 (HTTP ${res.status} 正常响应)`
            : res.status === 403
              ? 'IP/地区被 Anthropic 拒绝 (HTTP 403)'
              : `HTTP ${res.status}`,
        };
      } catch (err) {
        return { name: 'Anthropic API', ok: false, error: err.message, detail: err.message };
      }
    })(),
  ]);

  return [chatgptTrace, chatgptWeb, openaiApi, claudeTrace, claudePage, anthropicApi];
}

/**
 * Live probes routed NATURALLY through the user's current Google rules (no group switching).
 * Runs in two gentle batches with retry to avoid burst TLS resets on VLESS-Vision nodes.
 */
async function probeGoogleServices(proxyPort) {
  const runGemini = async () => {
    try {
      const res = await proxyFetchRetry('https://gemini.google.com/app', {
        proxyPort,
        timeout: 10000,
        headers: { 'User-Agent': BROWSER_UA },
      }, 1);
      const loc = res.headers.location || '';
      const unsupported = /faq|unsupported|not-available/i.test(loc)
        || /Gemini isn.t currently supported in your country|地区暂不支持/i.test(res.body);
      const ok = !unsupported && (res.status === 200 || (res.status >= 300 && res.status < 400));
      return {
        name: 'Gemini',
        ok,
        status: res.status,
        elapsedMs: res.elapsedMs,
        blocked: unsupported,
        detail: unsupported
          ? '提示当前地区不支持 Gemini（可能被“送中”或地区受限）'
          : `可达 (HTTP ${res.status})`,
      };
    } catch (err) {
      return { name: 'Gemini', ok: false, error: friendlyNetError(err), detail: friendlyNetError(err) };
    }
  };

  const runAiStudio = async () => {
    try {
      const res = await proxyFetchRetry('https://aistudio.google.com/', {
        proxyPort,
        timeout: 10000,
        headers: { 'User-Agent': BROWSER_UA },
      }, 1);
      const loc = res.headers.location || '';
      const unsupported = /available-regions|unsupported/i.test(loc);
      return {
        name: 'Google AI Studio',
        ok: !unsupported && (res.status === 200 || (res.status >= 300 && res.status < 400)),
        status: res.status,
        elapsedMs: res.elapsedMs,
        blocked: unsupported,
        detail: unsupported ? '跳转至地区受限提示页' : `可达 (HTTP ${res.status})`,
      };
    } catch (err) {
      return { name: 'Google AI Studio', ok: false, error: friendlyNetError(err), detail: friendlyNetError(err) };
    }
  };

  const runAntigravity = async () => {
    try {
      const res = await proxyFetchRetry('https://antigravity.google/', {
        proxyPort,
        timeout: 10000,
        headers: { 'User-Agent': BROWSER_UA },
      }, 1);
      return {
        name: 'Antigravity',
        ok: res.status === 200 || (res.status >= 300 && res.status < 400),
        status: res.status,
        elapsedMs: res.elapsedMs,
        detail: res.status === 200 ? '正常可达' : `HTTP ${res.status}`,
      };
    } catch (err) {
      return { name: 'Antigravity', ok: false, error: friendlyNetError(err), detail: friendlyNetError(err) };
    }
  };

  const runGoogleRep = async () => {
    try {
      let res;
      try {
        res = await proxyFetch('https://www.google.com/search?q=openai&hl=en', {
          proxyPort,
          timeout: 8000,
          headers: { 'User-Agent': BROWSER_UA },
        });
      } catch {
        // Fallback to policies.google.com/terms if www.google.com rejects non-browser TLS
        res = await proxyFetchRetry('https://policies.google.com/terms?hl=en', {
          proxyPort,
          timeout: 8000,
          headers: { 'User-Agent': BROWSER_UA },
        }, 1);
      }
      const loc = res.headers.location || '';
      const isSorry = res.status === 429
        || /google\.com\/sorry/i.test(loc)
        || /unusual traffic from your computer network/i.test(res.body);

      let detectedRegion = null;
      const mGl = res.body.match(/"gl"\s*:\s*"([A-Z]{2})"/i)
        || res.body.match(/\bcr=country([A-Z]{2})\b/)
        || res.body.match(/Country version:\s*([A-Za-z ]+)/i);
      if (mGl) detectedRegion = mGl[1].trim();

      const upper = (detectedRegion || '').toUpperCase();
      const isSongZhong = upper === 'CN' || upper === 'HK' || upper === 'CHINA' || upper === 'HONG KONG';

      return {
        name: 'Google 信誉 / 防送中',
        ok: !isSorry && !isSongZhong && (res.status === 200 || res.status === 302),
        status: res.status,
        elapsedMs: res.elapsedMs,
        captcha: isSorry,
        songZhong: isSongZhong,
        detectedRegion: upper.length === 2 ? upper : null,
        detail: isSorry
          ? '触发 Google /sorry 人机验证（该 IP 共享度高或信誉偏低）'
          : isSongZhong
            ? `疑似“送中”：Google 识别地区为 ${detectedRegion}`
            : `未触发验证码${detectedRegion ? ` · Google 识别地区: ${detectedRegion}` : ''}`,
      };
    } catch (err) {
      const shortMsg = friendlyNetError(err);
      return { name: 'Google 信誉 / 防送中', ok: false, error: shortMsg, detail: shortMsg };
    }
  };

  const [gemini, aiStudio] = await Promise.all([runGemini(), runAiStudio()]);
  const [antigravity, googleRep] = await Promise.all([runAntigravity(), runGoogleRep()]);
  return [gemini, aiStudio, antigravity, googleRep];
}

/**
 * Evaluate composite IP purity & AI risk across all collected sources:
 *  - Multi-DB Geo consistency (ip-api / ipinfo / ipapi.is / proxycheck / IPPure / CF Trace)
 *  - Multi-source risk scores (proxycheck.io + IPPure)
 *  - IP type & native/broadcast status
 *  - Proxy / VPN / Abuse flags + 4x DNSBL blacklists
 *  - IPv6 egress consistency & reputation
 *  - Live AI / Google probes
 *
 * Returns both `score` (0 best .. 100 worst risk, for backward-compatible sorting)
 * and `purityScore` (100 - score, 0 worst .. 100 best composite purity score).
 */
function evaluateAiRisk({ egress, purity, ipv6Geo, probes = [], isDirect = false, isReject = false }) {
  if (isDirect) {
    return {
      level: 'low',
      label: '直连 (DIRECT)',
      score: 0,
      purityScore: 100,
      primaryCountry: 'DIRECT',
      ipType: 'direct',
      isNative: null,
      flags: [],
      geoConsensus: null,
      sources: [],
      breakdown: [],
      reasons: [],
      positives: ['当前分组走本地直连，不经过代理节点、不消耗订阅流量'],
    };
  }
  if (isReject) {
    return {
      level: 'medium',
      label: '拦截 (REJECT)',
      score: 0,
      purityScore: 0,
      primaryCountry: '',
      ipType: 'reject',
      isNative: null,
      flags: [],
      geoConsensus: null,
      sources: [],
      breakdown: [],
      reasons: ['当前分组设置为拦截 (REJECT)'],
      positives: [],
    };
  }

  const reasons = [];
  const positives = [];
  const breakdown = [];
  let level = 'low'; // 'low' | 'medium' | 'high'
  let score = 0; // 0 (best) .. 100 (worst risk)

  const escalate = (target) => {
    const rank = { low: 0, medium: 1, high: 2 };
    if (rank[target] > rank[level]) level = target;
  };

  const ipApi = purity?.ipApi?.ok ? purity.ipApi.data : null;
  const proxyCheck = purity?.proxyCheck?.ok ? purity.proxyCheck.data : null;
  const ipinfo = purity?.ipinfo?.ok ? purity.ipinfo.data : null;
  const ipapiIs = purity?.ipapiIs?.ok ? purity.ipapiIs.data : null;
  const dnsbl = purity?.dnsbl || null;
  const ippure = egress?.ippure || null;

  if (!egress?.ipv4) {
    return {
      level: 'high',
      label: '无法检测',
      score: 100,
      purityScore: 0,
      primaryCountry: '',
      ipType: 'unknown',
      isNative: null,
      flags: [],
      geoConsensus: null,
      sources: [],
      breakdown: [],
      reasons: [`无法通过该节点获取出口 IP: ${egress?.error || '连接失败'}`],
      positives: [],
    };
  }

  // Build unified per-source telemetry table
  const sources = [];
  if (ippure) {
    const flags = [];
    if (ippure.isResidential === true) flags.push('住宅');
    else if (ippure.isResidential === false) flags.push('非住宅');
    if (ippure.isBroadcast === true) flags.push('广播');
    else if (ippure.isBroadcast === false) flags.push('原生');
    sources.push({
      source: 'IPPure',
      ok: true,
      countryCode: normalizeCountryCode(ippure.countryCode),
      risk: typeof ippure.fraudScore === 'number' ? ippure.fraudScore : null,
      statusText: flags.join(' · ') || '正常',
      elapsedMs: ippure.elapsedMs || null,
    });
  }
  if (purity?.proxyCheck) {
    if (proxyCheck) {
      const tagParts = [];
      if (proxyCheck.type) tagParts.push(proxyCheck.type);
      tagParts.push(proxyCheck.proxy ? 'Proxy: YES' : 'Proxy: NO');
      sources.push({
        source: 'proxycheck.io',
        ok: true,
        countryCode: proxyCheck.countryCode,
        risk: proxyCheck.risk,
        statusText: tagParts.join(' · '),
        elapsedMs: purity.proxyCheck.elapsedMs || null,
      });
    } else if (!purity.proxyCheck.skipped) {
      sources.push({
        source: 'proxycheck.io',
        ok: false,
        countryCode: null,
        risk: null,
        statusText: `失败 (${purity.proxyCheck.error || '不可用'})`,
      });
    }
  }
  if (purity?.ipApi) {
    if (ipApi) {
      const tagParts = [];
      if (ipApi.hosting) tagParts.push('Hosting');
      if (ipApi.mobile) tagParts.push('Mobile');
      if (!ipApi.hosting && !ipApi.mobile) tagParts.push('ISP/住宅');
      tagParts.push(ipApi.proxy ? 'Proxy: YES' : 'Proxy: NO');
      sources.push({
        source: 'ip-api.com',
        ok: true,
        countryCode: ipApi.countryCode,
        risk: null,
        statusText: tagParts.join(' · '),
        elapsedMs: purity.ipApi.elapsedMs || null,
      });
    } else if (!purity.ipApi.skipped) {
      sources.push({
        source: 'ip-api.com',
        ok: false,
        countryCode: null,
        risk: null,
        statusText: `失败 (${purity.ipApi.error || '不可用'})`,
      });
    }
  }
  if (purity?.ipinfo && !purity.ipinfo.skipped) {
    if (ipinfo) {
      sources.push({
        source: 'ipinfo.io',
        ok: true,
        countryCode: ipinfo.countryCode,
        risk: null,
        statusText: [ipinfo.city, ipinfo.asn].filter(Boolean).join(' · ') || '正常',
        elapsedMs: purity.ipinfo.elapsedMs || null,
      });
    } else {
      sources.push({
        source: 'ipinfo.io',
        ok: false,
        countryCode: null,
        risk: null,
        statusText: `失败 (${purity.ipinfo.error || '不可用'})`,
      });
    }
  }
  if (purity?.ipapiIs && !purity.ipapiIs.skipped) {
    if (ipapiIs) {
      const tags = [];
      if (ipapiIs.isBogon) tags.push('Bogon');
      if (ipapiIs.isDatacenter) tags.push('Datacenter');
      if (ipapiIs.isProxy) tags.push('Proxy');
      if (ipapiIs.isVpn) tags.push('VPN');
      if (ipapiIs.isTor) tags.push('Tor');
      if (ipapiIs.isAbuser) tags.push('Abuser');
      sources.push({
        source: 'api.ipapi.is',
        ok: true,
        countryCode: ipapiIs.countryCode,
        risk: null,
        statusText: tags.length ? tags.join(' · ') : ([ipapiIs.city, ipapiIs.asn].filter(Boolean).join(' · ') || '无异常'),
        elapsedMs: purity.ipapiIs.elapsedMs || null,
      });
    } else {
      sources.push({
        source: 'api.ipapi.is',
        ok: false,
        countryCode: null,
        risk: null,
        statusText: `失败 (${purity.ipapiIs.error || '不可用'})`,
      });
    }
  }
  if (dnsbl && !dnsbl.skipped) {
    const listedCount = dnsbl.listed?.length || 0;
    sources.push({
      source: `DNSBL 黑名单 (${dnsbl.checked}/${dnsbl.total})`,
      ok: dnsbl.ok,
      countryCode: null,
      risk: dnsbl.ok ? (listedCount === 0 ? 0 : Math.min(100, listedCount * 35)) : null,
      statusText: !dnsbl.ok
        ? '查询失败'
        : listedCount === 0
          ? `全部未命中 (${dnsbl.zones.filter((z) => z.ok).map((z) => z.name.split(' ')[0]).join('/')})`
          : `命中: ${dnsbl.listed.join(', ')}`,
    });
  }

  // 1. Multi-DB Country / Region Consensus & Compliance
  const geoVotes = [];
  const addVote = (src, code) => {
    const cc = normalizeCountryCode(code);
    if (cc) geoVotes.push({ source: src, countryCode: cc });
  };
  addVote('ip-api', ipApi?.countryCode);
  addVote('proxycheck', proxyCheck?.countryCode);
  addVote('ipinfo', ipinfo?.countryCode);
  addVote('ipapi.is', ipapiIs?.countryCode);
  addVote('IPPure', ippure?.countryCode);
  for (const probe of probes) {
    if (probe.loc) addVote(probe.name, probe.loc);
    if (probe.detectedRegion) addVote(probe.name, probe.detectedRegion);
  }

  const voteCounts = new Map();
  for (const v of geoVotes) {
    voteCounts.set(v.countryCode, (voteCounts.get(v.countryCode) || 0) + 1);
  }
  const sortedVotes = [...voteCounts.entries()].sort((a, b) => b[1] - a[1]);
  const primaryCountry = sortedVotes[0]?.[0] || '';
  const consistentCount = sortedVotes[0]?.[1] || 0;
  const totalGeoCount = geoVotes.length;
  const uniqueCountries = [...voteCounts.keys()];
  const geoConsensus = {
    primaryCountry,
    totalCount: totalGeoCount,
    consistentCount,
    countries: uniqueCountries,
    isConsistent: totalGeoCount > 0 && uniqueCountries.length === 1,
  };

  const hitBlockedCountry = uniqueCountries.find((c) => AI_BLOCKED_COUNTRIES.has(c));
  if (hitBlockedCountry) {
    escalate('high');
    score = Math.max(score, 90);
    reasons.push(`地区红线：检测到 AI 不支持/受限地区 (${hitBlockedCountry})，极易报错 403 或触发账号风控`);
    breakdown.push({ dimension: '多库地理归属', impact: '红线 (>=90风险)', status: 'bad', detail: `命中受限地区 ${hitBlockedCountry}` });
  } else if (uniqueCountries.length > 1) {
    escalate('medium');
    score += 15;
    reasons.push(`多库地区不一致 (${uniqueCountries.join(' / ')})，可能存在广播漂移或定位偏差`);
    breakdown.push({ dimension: '多库地理归属', impact: '+15 风险', status: 'warn', detail: `${consistentCount}/${totalGeoCount} 存在分歧 (${uniqueCountries.join('/')})` });
  } else if (primaryCountry) {
    positives.push(`多库归属一致 (${consistentCount}/${totalGeoCount} 均为 ${primaryCountry})，属于主流 AI 支持地区`);
    breakdown.push({ dimension: '多库地理归属', impact: '+0', status: 'good', detail: `${consistentCount}/${totalGeoCount} 全部一致 (${primaryCountry})` });
  }

  // 2. Hard Security Flags (Proxy / VPN / Tor / Abuse / Bogon / DNSBL Blacklists)
  const hardFlags = new Set();
  if (ipApi?.proxy) hardFlags.add('Proxy(ip-api)');
  if (proxyCheck?.proxy) {
    const pType = String(proxyCheck.type || '').toUpperCase();
    hardFlags.add(pType === 'VPN' ? 'VPN(proxycheck)' : 'Proxy(proxycheck)');
  }
  if (ipapiIs?.isProxy) hardFlags.add('Proxy(ipapi.is)');
  if (ipapiIs?.isVpn) hardFlags.add('VPN(ipapi.is)');
  if (ipapiIs?.isTor) hardFlags.add('Tor');
  if (ipapiIs?.isAbuser) hardFlags.add('Abuser(滥用)');
  if (ipapiIs?.isBogon) hardFlags.add('Bogon');
  if (dnsbl?.listed?.length > 0) {
    hardFlags.add(`黑名单(${dnsbl.listed.join(',')})`);
  }

  const hasHardFlags = hardFlags.size > 0;
  if (hasHardFlags) {
    escalate('high');
    const flagFloor = Math.min(95, 72 + (hardFlags.size - 1) * 8);
    score = Math.max(score, flagFloor);
    reasons.push(`命中高危风险/黑名单标记: ${[...hardFlags].join('、')}`);
    breakdown.push({ dimension: '代理与黑名单检查', impact: `高危 (>=${flagFloor}风险)`, status: 'bad', detail: [...hardFlags].join(' · ') });
  } else {
    const blNote = dnsbl && !dnsbl.skipped && dnsbl.ok ? ` · DNSBL 0/${dnsbl.checked} 干净` : '';
    positives.push(`未命中 Proxy / VPN / Tor / 滥用标记${blNote}`);
    breakdown.push({ dimension: '代理与黑名单检查', impact: '+0', status: 'good', detail: `无代理/滥用标记${blNote}` });
  }

  // 3. IP Type (Residential / ISP vs Business vs Hosting / Datacenter)
  const pcType = String(proxyCheck?.type || '').toLowerCase();
  const isHosting = pcType === 'hosting'
    || ipApi?.hosting === true
    || ipapiIs?.isDatacenter === true
    || (ippure?.isResidential === false && pcType !== 'residential');
  const isResidential = !isHosting && (
    pcType === 'residential'
    || ippure?.isResidential === true
    || (ipApi && ipApi.hosting === false && ipApi.proxy === false)
  );
  const isBusiness = !isHosting && !isResidential && (pcType === 'business' || ipapiIs?.companyType === 'business');
  const ipType = isResidential ? 'residential' : isBusiness ? 'business' : isHosting ? 'hosting' : 'unknown';

  // 4. Multi-Source Risk Score Aggregation (proxycheck.io + IPPure)
  const pcRisk = typeof proxyCheck?.risk === 'number' ? proxyCheck.risk : null;
  const ippureScore = typeof ippure?.fraudScore === 'number' ? ippure.fraudScore : null;

  // proxycheck.io assigns a fixed baseline risk=33 to every clean Hosting IP even with proxy=no & 0 abuse.
  // Normalize clean hosting floor slightly so it doesn't double-penalize alongside the Hosting type term.
  const effectivePcRisk = (pcRisk !== null && isHosting && !hasHardFlags && pcRisk <= 35)
    ? Math.round(pcRisk * 0.7)
    : pcRisk;

  let baseRisk = null;
  if (effectivePcRisk !== null && ippureScore !== null) {
    baseRisk = Math.round(effectivePcRisk * 0.55 + ippureScore * 0.45);
  } else if (effectivePcRisk !== null) {
    baseRisk = effectivePcRisk;
  } else if (ippureScore !== null) {
    baseRisk = ippureScore;
  }

  if (baseRisk !== null) {
    score = Math.max(score, Math.min(100, score + baseRisk));
    const scoreParts = [];
    if (pcRisk !== null) scoreParts.push(`proxycheck ${pcRisk}`);
    if (ippureScore !== null) scoreParts.push(`IPPure ${ippureScore}`);
    breakdown.push({
      dimension: '多源风控基础分',
      impact: `+${baseRisk} 风险`,
      status: baseRisk <= 25 ? 'good' : baseRisk <= 50 ? 'warn' : 'bad',
      detail: scoreParts.join(' · '),
    });
  }

  // Apply IP Type weight
  if (ipType === 'residential') {
    positives.push('识别为住宅/家宽 ISP IP，对 ChatGPT / Claude / Gemini 友好');
    breakdown.push({ dimension: 'IP 属性类型', impact: '+0', status: 'good', detail: '住宅 / 家宽 ISP' });
  } else if (ipType === 'business') {
    score = Math.min(100, score + 4);
    positives.push('识别为商宽/企业 IP，稳定性与兼容性较好');
    breakdown.push({ dimension: 'IP 属性类型', impact: '+4 风险', status: 'good', detail: '商宽 / Business' });
  } else if (ipType === 'hosting') {
    const hostingPenalty = hasHardFlags ? 0 : 8;
    score = Math.min(100, score + hostingPenalty);
    if (!hasHardFlags && !hitBlockedCountry && score <= 35) {
      positives.push('干净机房 IP（Hosting，无代理/黑名单标记），独享场景适合 AI 开发与日常使用');
      breakdown.push({ dimension: 'IP 属性类型', impact: `+${hostingPenalty} 风险`, status: 'warn', detail: '机房 Hosting（无滥用，独享友好）' });
    } else {
      escalate('medium');
      reasons.push('识别为机房/托管 IP (Hosting)，若多人共享较易触发 Claude/ChatGPT 验证');
      breakdown.push({ dimension: 'IP 属性类型', impact: `+${hostingPenalty} 风险`, status: 'warn', detail: '机房 Hosting' });
    }
  }

  // 5. Native vs Broadcast
  const isNative = ippure?.isBroadcast === false ? true : ippure?.isBroadcast === true ? false : null;
  if (isNative === false) {
    score = Math.min(100, score + 8);
    reasons.push('检测到广播 IP（非本土原生），部分 AI/流媒体可能误判归属地');
    breakdown.push({ dimension: '原生 / 广播', impact: '+8 风险', status: 'warn', detail: '广播 IP' });
  } else if (isNative === true) {
    positives.push('本土原生 IP，归属地稳定');
    breakdown.push({ dimension: '原生 / 广播', impact: '+0', status: 'good', detail: '本土原生 IP' });
  }

  // 6. IPv6 Consistency & Reputation
  if (egress.ipv6) {
    const v6Country = normalizeCountryCode(ipv6Geo?.countryCode);
    const v6Proxy = ipv6Geo?.proxy === true;
    if (v6Country && AI_BLOCKED_COUNTRIES.has(v6Country)) {
      escalate('high');
      score = Math.max(score, 85);
      reasons.push(`IPv6 泄漏风险：检测到 IPv6 出口位于受限地区 ${v6Country} (${egress.ipv6})`);
      breakdown.push({ dimension: 'IPv6 一致性', impact: '高危 (>=85风险)', status: 'bad', detail: `受限地区 ${v6Country}` });
    } else if (v6Country && primaryCountry && v6Country !== primaryCountry) {
      escalate('medium');
      score = Math.min(100, score + 12);
      reasons.push(`IPv4 (${primaryCountry}) 与 IPv6 (${v6Country}) 地区不一致，建议统一或关闭 IPv6`);
      breakdown.push({ dimension: 'IPv6 一致性', impact: '+12 风险', status: 'warn', detail: `IPv4=${primaryCountry} vs IPv6=${v6Country}` });
    } else if (v6Proxy) {
      escalate('medium');
      score = Math.min(100, score + 15);
      reasons.push(`IPv6 出口 (${egress.ipv6}) 被 proxycheck 标记为代理`);
      breakdown.push({ dimension: 'IPv6 一致性', impact: '+15 风险', status: 'warn', detail: `IPv6 命中代理标记` });
    } else {
      const v6RiskText = typeof ipv6Geo?.risk === 'number' ? ` · 风险 ${ipv6Geo.risk}` : '';
      positives.push(`IPv6 出口一致 (${v6Country || '已检测'}${v6RiskText})`);
      breakdown.push({ dimension: 'IPv6 一致性', impact: '+0', status: 'good', detail: `${v6Country || '正常'}${v6RiskText}` });
    }
  } else {
    positives.push('仅 IPv4 出口，无 IPv6 跨区泄漏风险');
  }

  // 7. Live AI / Google Probe Checks
  let probeBlocked = 0;
  let probeCaptcha = 0;
  let probeOk = 0;
  for (const probe of probes) {
    if (probe.blocked || probe.songZhong) {
      probeBlocked += 1;
      escalate('high');
      score = Math.max(score, 85);
      reasons.push(`${probe.name} 实测异常：${probe.detail}`);
    } else if (probe.captcha || probe.challenge) {
      probeCaptcha += 1;
      escalate('medium');
      score = Math.max(score, 55);
      reasons.push(`${probe.name} 触发风控验证：${probe.detail}`);
    } else if (probe.ok) {
      probeOk += 1;
      positives.push(`${probe.name} 实测可达 (${probe.elapsedMs}ms)`);
    }
  }
  if (probes.length > 0) {
    breakdown.push({
      dimension: 'AI / Google 实测',
      impact: probeBlocked ? '红线 (>=85风险)' : probeCaptcha ? '中风险 (>=55风险)' : '+0',
      status: probeBlocked ? 'bad' : probeCaptcha ? 'warn' : 'good',
      detail: `${probeOk}/${probes.length} 直接放行${probeBlocked ? ` · ${probeBlocked} 项被拒` : ''}${probeCaptcha ? ` · ${probeCaptcha} 项弹验证` : ''}`,
    });
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  const purityScore = Math.max(0, Math.min(100, 100 - score));

  if (score >= 65) {
    escalate('high');
    reasons.push(`综合纯净度得分偏低 (${purityScore}/100，风险 ${score})，不建议用于主力 AI 账号`);
  } else if (score >= 36) {
    escalate('medium');
    reasons.push(`综合纯净度得分中等 (${purityScore}/100，风险 ${score})，日常可用但建议关注风控验证`);
  } else {
    positives.push(`综合纯净度得分良好 (${purityScore}/100，风险 ${score})`);
  }

  const labelMap = {
    low: (ipType === 'hosting' && score > 25) ? '可用 · 较低风险' : '推荐 · 低风险',
    medium: '谨慎使用 · 中风险',
    high: hitBlockedCountry ? '高风险 · 地区受限' : '高风险 · 不推荐',
  };

  return {
    level,
    label: labelMap[level],
    score,
    purityScore,
    primaryCountry,
    ipType,
    isNative,
    flags: [...hardFlags],
    geoConsensus,
    sources,
    breakdown,
    reasons,
    positives,
  };
}

const DUMMY_NODE_RE = /剩余流量|套餐到期|过期时间|官网|流量重置|距离下次重置|到期时间|expire|traffic/i;

function isRealLeafNode(proxies, name) {
  const p = proxies[name];
  if (!p || Array.isArray(p.all)) return false;
  if (['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'].includes(name)) return false;
  if (DUMMY_NODE_RE.test(name)) return false;
  return true;
}

/**
 * Fast exit IPv4 + IPPure check for batch ranking (skip IPv6 probe for speed).
 */
async function detectFastEgress(proxyPort) {
  const start = Date.now();
  let ipv4 = null;
  let ippure = null;
  let lastError = null;

  try {
    const res = await proxyFetch('https://my.ippure.com/v1/info', {
      proxyPort,
      timeout: 6500,
      headers: { 'User-Agent': HONEST_UA },
    });
    if (res.status === 200) {
      const json = JSON.parse(res.body);
      if (json && json.ip) {
        ippure = {
          ip: json.ip,
          asn: json.asn ? `AS${json.asn}` : null,
          asOrganization: json.asOrganization || null,
          country: json.country || null,
          countryCode: json.countryCode || null,
          region: json.region || null,
          city: json.city || null,
          fraudScore: typeof json.fraudScore === 'number' ? json.fraudScore : null,
          isResidential: typeof json.isResidential === 'boolean' ? json.isResidential : null,
          isBroadcast: typeof json.isBroadcast === 'boolean' ? json.isBroadcast : null,
          elapsedMs: res.elapsedMs,
        };
        if (isIPv4(json.ip)) ipv4 = json.ip;
      }
    }
  } catch (err) {
    lastError = friendlyNetError(err);
  }

  if (!ipv4) {
    try {
      const res = await proxyFetch('https://ipv4.icanhazip.com/', {
        proxyPort,
        timeout: 5500,
        headers: { 'User-Agent': HONEST_UA },
      });
      if (res.status === 200) {
        const ip = res.body.trim();
        if (isIPv4(ip)) ipv4 = ip;
      }
    } catch (err) {
      lastError = friendlyNetError(err);
    }
  }

  return {
    ipv4,
    ippure,
    elapsedMs: ippure?.elapsedMs || (Date.now() - start),
    error: ipv4 ? null : (lastError || '无法获取出口 IP'),
  };
}

function classifyGroupRole(name, matchGroup, hasSeparateGoogleGroup) {
  if (/^Ai\+$/i.test(name) || /🤖|openai|chatgpt|claude|\bai\b/i.test(name)) {
    return {
      role: hasSeparateGoogleGroup ? 'AI / ChatGPT / Claude' : 'AI / ChatGPT / Claude / Gemini / Antigravity',
      kind: 'ai',
    };
  }
  if (/^Google$/i.test(name) || /google|gemini/i.test(name)) {
    return { role: 'Google / Gemini / Antigravity', kind: 'google' };
  }
  if (/^手动选择$/.test(name) || /节点选择|🚀|手动|proxy/i.test(name)) {
    return { role: '默认主代理组', kind: 'main' };
  }
  if (matchGroup && name === matchGroup) {
    return { role: '兜底规则 (MATCH)', kind: 'match' };
  }
  if (/自动|♻️|url-test|auto/i.test(name)) {
    return { role: '自动测速分组', kind: 'auto' };
  }
  if (/广告|🛑|adblock|reject/i.test(name)) {
    return { role: '广告拦截组', kind: 'reject' };
  }
  return { role: '分流代理组', kind: 'custom' };
}

/**
 * Get current Clash Verge status snapshot without probing external IPs.
 */
export async function getDashboardStatus() {
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);
  const detected = detectKeyGroups(snap.proxies, snap.matchGroup);
  const defaultNames = new Set(detected.keyGroups.map((g) => g.name));
  const hasSeparateGoogleGroup = Boolean(detected.googleGroup);

  const groups = detected.keyGroups.map((g) => {
    const resolved = resolveProxyChain(snap.proxies, g.name);
    return {
      ...g,
      ...resolved,
    };
  });

  // All non-GLOBAL proxy groups for user multi-select
  const allGroups = Object.keys(snap.proxies)
    .filter((name) => name !== 'GLOBAL' && Array.isArray(snap.proxies[name]?.all))
    .map((name) => {
      const resolved = resolveProxyChain(snap.proxies, name);
      const meta = classifyGroupRole(name, snap.matchGroup, hasSeparateGoogleGroup);
      return {
        name,
        type: snap.proxies[name]?.type || 'Selector',
        role: meta.role,
        kind: meta.kind,
        isDefault: defaultNames.has(name),
        ...resolved,
      };
    });

  // Build group catalog for batch ranking & node switching
  const groupCatalog = Object.keys(snap.proxies)
    .filter((name) => name !== 'GLOBAL' && Array.isArray(snap.proxies[name]?.all))
    .map((name) => {
      const p = snap.proxies[name];
      const leafNodes = (p.all || []).filter((item) => isRealLeafNode(snap.proxies, item));
      return {
        name,
        type: p.type,
        now: p.now || '',
        leafNodes,
        selectable: p.type === 'Selector',
      };
    })
    .filter((g) => g.leafNodes.length > 0);

  return {
    ok: true,
    mode: snap.mode,
    mixedPort: snap.mixedPort,
    ipv6Enabled: snap.ipv6,
    matchGroup: snap.matchGroup,
    activePipe: snap.activePipe,
    groups,
    allGroups,
    groupCatalog,
    allSelectableGroups: detected.allSelectableGroups,
    allLeafNodes: detected.allLeafNodes.filter((n) => !DUMMY_NODE_RE.test(n)),
    cache: getCacheStats(),
  };
}

/**
 * Switch a Selector proxy group in Clash Verge to a chosen node.
 */
export async function selectGroupNode(groupName, nodeName) {
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);
  const group = snap.proxies[groupName];
  if (!group || !Array.isArray(group.all)) {
    throw new Error(`未找到代理组: ${groupName}`);
  }
  if (group.type !== 'Selector') {
    throw new Error(`分组「${groupName}」是自动测速组 (${group.type})，不能手动固定节点，请选择其他可手动切换的目标分组`);
  }
  if (!group.all.includes(nodeName)) {
    throw new Error(`分组「${groupName}」中不包含节点: ${nodeName}`);
  }

  await mihomoRequest(cfg, 'PUT', `/proxies/${encodeURIComponent(groupName)}`, { name: nodeName });
  return {
    ok: true,
    groupName,
    nodeName,
  };
}

/**
 * Pipelined fast egress detection for a specific node:
 * Holds the MATCH switch lock ONLY until the TLS handshake completes (~200-400ms,
 * guaranteeing Mihomo's sniffer/lazy-dial has permanently bound the connection to `nodeName`),
 * then immediately restores MATCH so HTTP body + ipok.io + ip-api all run concurrently!
 */
async function detectPipelinedEgressForNode(cfg, snap, nodeName) {
  const start = Date.now();
  let ipv4 = null;
  let ippure = null;
  let lastError = null;

  const openPinned = async (hostname) => {
    return await withTemporaryMatchProxy(cfg, snap.matchGroup, nodeName, async () => {
      return await openPinnedTlsTunnel(hostname, 443, {
        proxyPort: snap.mixedPort,
        timeout: 6000,
      });
    });
  };

  // 1. Primary: my.ippure.com/v1/info (returns IPv4 + fraudScore + isResidential + isBroadcast)
  try {
    const tlsSock = await openPinned('my.ippure.com');
    const res = await httpsFetchOnTlsSocket(tlsSock, 'https://my.ippure.com/v1/info', {
      timeout: 6500,
      headers: { 'User-Agent': HONEST_UA },
    });
    if (res.status === 200) {
      const json = JSON.parse(res.body);
      if (json && json.ip) {
        ippure = {
          ip: json.ip,
          asn: json.asn ? `AS${json.asn}` : null,
          asOrganization: json.asOrganization || null,
          country: json.country || null,
          countryCode: json.countryCode || null,
          region: json.region || null,
          city: json.city || null,
          fraudScore: typeof json.fraudScore === 'number' ? json.fraudScore : null,
          isResidential: typeof json.isResidential === 'boolean' ? json.isResidential : null,
          isBroadcast: typeof json.isBroadcast === 'boolean' ? json.isBroadcast : null,
          elapsedMs: Date.now() - start,
        };
        if (isIPv4(json.ip)) ipv4 = json.ip;
      }
    }
  } catch (err) {
    lastError = friendlyNetError(err);
  }

  // 2. Fallback: ipv4.icanhazip.com (Cloudflare IPv4 echo, hits MATCH, not in ProxyGFWlist)
  if (!ipv4) {
    try {
      const tlsSock = await openPinned('ipv4.icanhazip.com');
      const res = await httpsFetchOnTlsSocket(tlsSock, 'https://ipv4.icanhazip.com/', {
        timeout: 5500,
        headers: { 'User-Agent': HONEST_UA },
      });
      if (res.status === 200) {
        const ip = res.body.trim();
        if (isIPv4(ip)) ipv4 = ip;
      }
    } catch (err) {
      lastError = friendlyNetError(err);
    }
  }

  // 3. Third fallback: 1.1.1.1 trace (raw IP hits MATCH, verified via checkServerIdentity)
  if (!ipv4) {
    try {
      const tlsSock = await openPinned('1.1.1.1');
      const res = await httpsFetchOnTlsSocket(tlsSock, 'https://1.1.1.1/cdn-cgi/trace', {
        timeout: 5500,
        headers: { 'User-Agent': HONEST_UA },
      });
      if (res.status === 200) {
        const t = parseCfTrace(res.body);
        if (t.ip && isIPv4(t.ip)) ipv4 = t.ip;
      }
    } catch (err) {
      lastError = friendlyNetError(err);
    }
  }

  return {
    ipv4,
    ippure,
    elapsedMs: ippure?.elapsedMs || (Date.now() - start),
    error: ipv4 ? null : (lastError || '无法获取出口 IP'),
  };
}

/**
 * Scan leaf nodes inside a chosen proxy group CONCURRENTLY using pipelined CONNECT tunnels
 * and a parallel worker pool, emitting live full-detail scores after each node completes
 * and sorting from lowest AI risk (best) to highest risk.
 */
export async function rankGroupNodes({
  groupName,
  filter = '',
  limit = 15,
  mode = 'full',
  concurrency = 5,
  forceRefresh = false,
  onProgress = () => {},
  signal = null,
} = {}) {
  const startedAt = Date.now();
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);

  const group = snap.proxies[groupName];
  if (!group || !Array.isArray(group.all)) {
    throw new Error(`未找到代理组: ${groupName}`);
  }
  if (!snap.matchGroup) {
    throw new Error('未检测到 MATCH 兜底分组，无法执行分组批量测速');
  }

  const matchAllowed = new Set(snap.proxies[snap.matchGroup]?.all || []);
  const kw = String(filter || '').trim().toLowerCase();

  let candidates = group.all.filter((name) => isRealLeafNode(snap.proxies, name) && matchAllowed.has(name));
  if (kw) {
    candidates = candidates.filter((name) => name.toLowerCase().includes(kw));
  }

  const totalMatched = candidates.length;
  const cap = Number(limit) > 0 ? Number(limit) : candidates.length;
  const targets = candidates.slice(0, cap);

  if (!targets.length) {
    throw new Error(kw ? `分组「${groupName}」中没有匹配关键词「${filter}」的可测节点` : `分组「${groupName}」中没有可测试的节点`);
  }

  const isFullMode = mode !== 'fast';
  const workerCount = Math.max(1, Math.min(10, Number(concurrency) || 5, targets.length));

  onProgress({
    stage: 'start',
    groupName,
    mode: isFullMode ? 'full' : 'fast',
    concurrency: workerCount,
    total: targets.length,
    totalMatched,
    message: `正在并发检测「${groupName}」中的 ${targets.length} 个节点（${workerCount} 并发 · ${isFullMode ? '6 源完整评分' : '3 源快速评分'}）...`,
  });

  const collected = [];
  let nextIdx = 0;
  let completedCount = 0;
  let aborted = false;

  const sortRows = (rows) => {
    const typeRank = (row) => {
      const t = row.ipType || 'unknown';
      if (t === 'residential') return 0;
      if (t === 'business') return 1;
      if (t === 'hosting') return 2;
      return 3;
    };
    return [...rows].sort((a, b) => {
      if (a.failed !== b.failed) return a.failed ? 1 : -1;
      if (a.score !== b.score) return a.score - b.score;
      const tr = typeRank(a) - typeRank(b);
      if (tr !== 0) return tr;
      return (a.egress?.elapsedMs || 99999) - (b.egress?.elapsedMs || 99999);
    });
  };

  const processOneNode = async (nodeName) => {
    let egress;
    try {
      egress = await detectPipelinedEgressForNode(cfg, snap, nodeName);
    } catch (err) {
      egress = { ipv4: null, ippure: null, elapsedMs: 0, error: friendlyNetError(err) };
    }

    if (signal?.aborted) {
      aborted = true;
      return;
    }

    const purity = egress.ipv4
      ? await fetchIpPurity(egress.ipv4, {
          proxyPort: snap.mixedPort,
          forceRefresh,
          includeDnsbl: isFullMode,
          fast: !isFullMode,
        })
      : null;

    if (signal?.aborted) {
      aborted = true;
      return;
    }

    const assessment = evaluateAiRisk({ egress, purity, ipv6Geo: null, probes: [] });
    const ipApi = purity?.ipApi?.ok ? purity.ipApi.data : null;
    const proxyCheck = purity?.proxyCheck?.ok ? purity.proxyCheck.data : null;
    const ipinfo = purity?.ipinfo?.ok ? purity.ipinfo.data : null;
    const ippure = egress?.ippure || null;
    const dnsbl = purity?.dnsbl && !purity.dnsbl.skipped ? purity.dnsbl : null;

    const row = {
      nodeName,
      nodeType: snap.proxies[nodeName]?.type || 'Unknown',
      mode: isFullMode ? 'full' : 'fast',
      egress,
      purity,
      assessment,
      failed: !egress?.ipv4,
      score: assessment.score,
      purityScore: assessment.purityScore,
      level: assessment.level,
      label: assessment.label,
      countryCode: assessment.primaryCountry || proxyCheck?.countryCode || ippure?.countryCode || ipApi?.countryCode || '',
      country: proxyCheck?.country || ippure?.country || ipApi?.country || '',
      city: proxyCheck?.city || ippure?.city || ipApi?.city || ipinfo?.city || '',
      asn: proxyCheck?.asn || ippure?.asn || ipinfo?.asn || (ipApi?.as ? ipApi.as.split(' ')[0] : ''),
      isp: proxyCheck?.provider || ippure?.asOrganization || ipApi?.isp || ipinfo?.org || '',
      ipType: assessment.ipType,
      isNative: assessment.isNative,
      proxyCheckRisk: typeof proxyCheck?.risk === 'number' ? proxyCheck.risk : null,
      ippureScore: typeof ippure?.fraudScore === 'number' ? ippure.fraudScore : null,
      geoConsistency: assessment.geoConsensus
        ? `${assessment.geoConsensus.consistentCount}/${assessment.geoConsensus.totalCount}`
        : null,
      blocklistListed: dnsbl?.ok ? (dnsbl.listed?.length ?? 0) : null,
      blocklistTotal: dnsbl?.ok ? (dnsbl.checked ?? dnsbl.total) : null,
      fromCache: Boolean(purity?.fromCache),
      flags: assessment.flags || [],
      summary: assessment.reasons.length ? assessment.reasons[0] : (assessment.positives[0] || '适合 AI 使用'),
    };

    collected.push(row);
    completedCount += 1;

    onProgress({
      stage: 'node_done',
      index: completedCount,
      total: targets.length,
      row,
      message: `已完成 ${completedCount}/${targets.length}（${workerCount} 并发测速中）· 最新完成: ${nodeName}`,
      cache: getCacheStats(),
    });
  };

  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      if (signal?.aborted) {
        aborted = true;
        return;
      }
      const idx = nextIdx;
      nextIdx += 1;
      if (idx >= targets.length) return;
      await processOneNode(targets[idx]);
    }
  });

  await Promise.all(workers);

  const uniqueIps = [...new Set(collected.map((r) => r.egress?.ipv4).filter(Boolean))];
  const batchMeta = {
    mode: isFullMode ? 'full' : 'fast',
    uniqueIpCount: uniqueIps.length,
    error: null,
  };

  const ranked = sortRows(collected).map((item, idx) => ({
    rank: idx + 1,
    ...item,
  }));

  const payload = {
    ok: true,
    aborted,
    mode: isFullMode ? 'full' : 'fast',
    concurrency: workerCount,
    groupName,
    filter,
    totalMatched,
    testedCount: ranked.length,
    uniqueIpCount: uniqueIps.length,
    elapsedMs: Date.now() - startedAt,
    batchMeta,
    ranked,
    cache: getCacheStats(),
  };

  onProgress({ stage: 'done', ...payload });
  return payload;
}

/**
 * Inspect IPv6 geolocation & proxycheck reputation.
 */
async function inspectIpv6Geo(ipv6, { proxyPort } = {}) {
  if (!ipv6 || !isIPv6(ipv6)) return null;
  const pc = await fetchProxyCheck(ipv6, { proxyPort });
  if (pc.ok && pc.data) {
    return {
      ip: ipv6,
      country: pc.data.country,
      countryCode: pc.data.countryCode,
      city: pc.data.city,
      isp: pc.data.provider,
      proxy: pc.data.proxy,
      type: pc.data.type,
      risk: pc.data.risk,
      source: 'proxycheck.io',
    };
  }
  try {
    const res = await proxyFetch(
      `http://ip-api.com/json/${encodeURIComponent(ipv6)}?fields=status,country,countryCode,isp,proxy,hosting`,
      { proxyPort, timeout: 6000, headers: { 'User-Agent': HONEST_UA } },
    );
    const j = JSON.parse(res.body);
    return j?.status === 'success'
      ? {
          ip: ipv6,
          country: j.country,
          countryCode: normalizeCountryCode(j.countryCode),
          isp: j.isp,
          proxy: Boolean(j.proxy),
          type: j.hosting ? 'Hosting' : null,
          risk: null,
          source: 'ip-api.com',
        }
      : null;
  } catch {
    return null;
  }
}

/**
 * Inspect one leaf node's egress IP + multi-source purity (temporarily pointing MATCH group if needed).
 */
async function inspectLeafNode(cfg, snap, leafName, { forceRefresh = false, includeDnsbl = true } = {}) {
  if (leafName === 'DIRECT') {
    return {
      leafName,
      isDirect: true,
      egress: { ipv4: null, ipv6: null, error: '当前为直连 (DIRECT)，未走代理节点' },
      purity: null,
      ipv6Geo: null,
    };
  }

  const currentMatchResolved = snap.matchGroup
    ? resolveProxyChain(snap.proxies, snap.matchGroup)
    : null;

  let egress;
  if (snap.mode === 'global') {
    egress = await detectEgressViaCurrentMatch(snap.mixedPort);
  } else if (currentMatchResolved && currentMatchResolved.leafName === leafName) {
    // Already routed via MATCH — zero switching needed!
    egress = await detectEgressViaCurrentMatch(snap.mixedPort);
  } else if (snap.matchGroup) {
    egress = await withTemporaryMatchProxy(cfg, snap.matchGroup, leafName, async () => {
      return await detectEgressViaCurrentMatch(snap.mixedPort);
    });
  } else {
    throw new Error('未找到 MATCH 兜底分组，无法自动检测该节点出口 IP');
  }

  const [purity, ipv6Geo] = await Promise.all([
    egress.ipv4
      ? fetchIpPurity(egress.ipv4, { proxyPort: snap.mixedPort, forceRefresh, includeDnsbl })
      : Promise.resolve(null),
    egress.ipv6 ? inspectIpv6Geo(egress.ipv6, { proxyPort: snap.mixedPort }) : Promise.resolve(null),
  ]);

  return {
    leafName,
    isDirect: false,
    egress,
    purity,
    ipv6Geo,
  };
}

/**
 * Scan selected groups (or auto-detected key groups if none specified) with
 * pipelined concurrency, deduplication, multi-source purity, and live AI/Google probes.
 */
export async function scanKeyGroups({ groups: requestedGroups = null, forceRefresh = false, includeDnsbl = true, useIpok } = {}) {
  const effectiveDnsbl = includeDnsbl !== false && useIpok !== false;
  const startedAt = Date.now();
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);
  const detected = detectKeyGroups(snap.proxies, snap.matchGroup);
  const hasSeparateGoogleGroup = Boolean(detected.googleGroup);

  let targetDefs;
  if (Array.isArray(requestedGroups) && requestedGroups.length > 0) {
    const seen = new Set();
    targetDefs = [];
    for (const rawName of requestedGroups) {
      const name = String(rawName || '').trim();
      if (!name || seen.has(name) || !snap.proxies[name]) continue;
      seen.add(name);
      const meta = classifyGroupRole(name, snap.matchGroup, hasSeparateGoogleGroup);
      targetDefs.push({ name, role: meta.role, kind: meta.kind });
    }
    if (!targetDefs.length) {
      throw new Error('所选分组在当前订阅中不存在，请刷新分组状态后重试');
    }
  } else {
    targetDefs = detected.keyGroups;
  }

  const groupInfos = targetDefs.map((g) => ({
    ...g,
    ...resolveProxyChain(snap.proxies, g.name),
  }));

  // 1. Run natural live probes for AI and Google in parallel (zero switching!)
  const hasAiGroup = groupInfos.some((g) => g.kind === 'ai');
  const hasGoogleGroup = groupInfos.some((g) => g.kind === 'google');
  const needGoogleProbesOnAi = hasAiGroup && !hasSeparateGoogleGroup;

  const [aiProbes, googleProbes] = await Promise.all([
    hasAiGroup ? probeAiServices(snap.mixedPort) : Promise.resolve([]),
    (hasGoogleGroup || needGoogleProbesOnAi) ? probeGoogleServices(snap.mixedPort) : Promise.resolve([]),
  ]);

  // Capture IPv6 observed via Cloudflare Trace on AI group (e.g. dual-stack VPS outbound)
  const aiTraceIpv6 = aiProbes.find((p) => p?.ip && isIPv6(p.ip))?.ip || null;
  const aiLeafName = groupInfos.find((g) => g.kind === 'ai')?.leafName || null;

  // 2. Deduplicate unique leaf nodes and fetch egress + multi-source purity concurrently
  const uniqueLeaves = [...new Set(groupInfos.map((g) => g.leafName))];
  const matchAllowed = new Set(snap.matchGroup ? (snap.proxies[snap.matchGroup]?.all || []) : []);

  const leafResults = new Map();
  await Promise.all(uniqueLeaves.map(async (leafName) => {
    if (leafName === 'DIRECT') {
      leafResults.set(leafName, {
        leafName,
        isDirect: true,
        isReject: false,
        egress: { ipv4: null, ipv6: null, error: null },
        purity: null,
        ipv6Geo: null,
      });
      return;
    }
    if (leafName === 'REJECT' || leafName === 'REJECT-DROP') {
      leafResults.set(leafName, {
        leafName,
        isDirect: false,
        isReject: true,
        egress: { ipv4: null, ipv6: null, error: null },
        purity: null,
        ipv6Geo: null,
      });
      return;
    }

    let egress;
    try {
      if (snap.mode === 'global') {
        egress = await detectEgressViaCurrentMatch(snap.mixedPort);
      } else if (snap.matchGroup && matchAllowed.has(leafName)) {
        const fast = await detectPipelinedEgressForNode(cfg, snap, leafName);
        egress = {
          ipv4: fast.ipv4,
          ipv6: (leafName === aiLeafName && aiTraceIpv6) ? aiTraceIpv6 : null,
          ippure: fast.ippure,
          error: fast.error,
        };
      } else {
        egress = { ipv4: null, ipv6: null, error: `兜底分组「${snap.matchGroup || '无'}」不包含节点 ${leafName}` };
      }
    } catch (err) {
      egress = { ipv4: null, ipv6: null, error: friendlyNetError(err) };
    }

    const [purity, ipv6Geo] = await Promise.all([
      egress.ipv4
        ? fetchIpPurity(egress.ipv4, { proxyPort: snap.mixedPort, forceRefresh, includeDnsbl: effectiveDnsbl })
        : Promise.resolve(null),
      egress.ipv6 ? inspectIpv6Geo(egress.ipv6, { proxyPort: snap.mixedPort }) : Promise.resolve(null),
    ]);
    leafResults.set(leafName, { leafName, isDirect: false, isReject: false, egress, purity, ipv6Geo });
  }));

  // 3. Assemble per-group reports
  const results = groupInfos.map((g) => {
    const leafData = leafResults.get(g.leafName);
    let probes = [];
    if (g.kind === 'ai') {
      probes = needGoogleProbesOnAi ? [...aiProbes, ...googleProbes] : aiProbes;
    } else if (g.kind === 'google') {
      probes = googleProbes;
    }
    const assessment = evaluateAiRisk({
      egress: leafData.egress,
      purity: leafData.purity,
      ipv6Geo: leafData.ipv6Geo,
      probes,
      isDirect: leafData.isDirect,
      isReject: leafData.isReject,
    });
    return {
      group: g.name,
      role: g.role,
      kind: g.kind,
      chain: g.chain,
      leafName: g.leafName,
      leafType: g.leafType,
      egress: leafData.egress,
      purity: leafData.purity,
      ipv6Geo: leafData.ipv6Geo,
      probes,
      assessment,
    };
  });

  // 4. Cross-group consistency notices (e.g. Ai+ and Google in different countries)
  const crossWarnings = [];
  const aiCard = results.find((r) => r.kind === 'ai');
  const googleCard = results.find((r) => r.kind === 'google');
  const mainCard = results.find((r) => r.kind === 'main');

  if (snap.mode !== 'rule') {
    crossWarnings.push(`当前 Clash Verge 处于「${snap.mode}」模式，规则分流未生效，所有流量均按当前模式路由。`);
  }
  if (aiCard?.assessment?.primaryCountry && googleCard?.assessment?.primaryCountry
    && aiCard.assessment.primaryCountry !== googleCard.assessment.primaryCountry) {
    crossWarnings.push(
      `跨区提示：Ai+ 组 (${aiCard.assessment.primaryCountry}) 与 Google 组 (${googleCard.assessment.primaryCountry}) 当前位于不同国家。`,
    );
  }
  if (mainCard?.egress?.ipv4 && aiCard?.egress?.ipv4 && mainCard.egress.ipv4 !== aiCard.egress.ipv4) {
    crossWarnings.push(
      `分流提示：默认主组「${mainCard.group}」(${mainCard.egress.ipv4}) 与「${aiCard.group}」(${aiCard.egress.ipv4}) 出口 IP 不同，直接开浏览器测 IP 看到的是主组 IP。`,
    );
  }

  return {
    ok: true,
    scannedAt: Date.now(),
    elapsedMs: Date.now() - startedAt,
    mode: snap.mode,
    mixedPort: snap.mixedPort,
    matchGroup: snap.matchGroup,
    results,
    crossWarnings,
    cache: getCacheStats(),
  };
}

/**
 * Trial-test any single leaf node from the subscription without changing Ai+/Google/手动选择.
 */
export async function testSingleNode(nodeName, { forceRefresh = false, includeDnsbl = true, useIpok } = {}) {
  const effectiveDnsbl = includeDnsbl !== false && useIpok !== false;
  const startedAt = Date.now();
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);

  if (!snap.proxies[nodeName]) {
    throw new Error(`订阅中未找到节点: ${nodeName}`);
  }

  const leafData = await inspectLeafNode(cfg, snap, nodeName, { forceRefresh, includeDnsbl: effectiveDnsbl });
  const assessment = evaluateAiRisk({
    egress: leafData.egress,
    purity: leafData.purity,
    ipv6Geo: leafData.ipv6Geo,
    probes: [],
  });

  return {
    ok: true,
    scannedAt: Date.now(),
    elapsedMs: Date.now() - startedAt,
    result: {
      group: '单节点试测',
      role: '临时试测（已自动还原原配置）',
      kind: 'trial',
      chain: [nodeName],
      leafName: nodeName,
      leafType: snap.proxies[nodeName]?.type || 'Unknown',
      egress: leafData.egress,
      purity: leafData.purity,
      ipv6Geo: leafData.ipv6Geo,
      probes: [],
      assessment,
    },
    cache: getCacheStats(),
  };
}

function sleepAbortable(ms, signal) {
  if (!ms || ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Rate-limited group latency test using Mihomo's native /proxies/{name}/delay endpoint.
 * Prevents single-entry airports (e.g. 快冲云) from triggering firewall/gateway burst limits,
 * and automatically syncs measured delays back into Clash Verge's UI.
 */
export async function speedtestGroupNodes({
  groupName,
  filter = '',
  concurrency = 3,
  intervalMs = 400,
  timeoutMs = 5000,
  testUrl = 'https://www.gstatic.com/generate_204',
  onProgress = () => {},
  signal = null,
} = {}) {
  const startedAt = Date.now();
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);

  const group = snap.proxies[groupName];
  if (!group || !Array.isArray(group.all)) {
    throw new Error(`未找到代理组: ${groupName}`);
  }

  const kw = String(filter || '').trim().toLowerCase();
  const seen = new Set();
  const candidates = [];
  for (const name of group.all) {
    if (seen.has(name)) continue;
    if (!isRealLeafNode(snap.proxies, name)) continue;
    seen.add(name);
    if (kw && !name.toLowerCase().includes(kw)) continue;
    candidates.push(name);
  }

  if (!candidates.length) {
    throw new Error(kw ? `分组「${groupName}」中没有匹配关键词「${filter}」的节点` : `分组「${groupName}」中没有可测速的节点`);
  }

  const workerCount = Math.max(1, Math.min(8, Number(concurrency) || 3, candidates.length));
  const safeInterval = Math.max(0, Math.min(5000, Number(intervalMs) || 0));
  const safeTimeout = Math.max(1500, Math.min(15000, Number(timeoutMs) || 5000));
  const safeUrl = /^https?:\/\//i.test(String(testUrl || '').trim())
    ? String(testUrl).trim()
    : 'https://www.gstatic.com/generate_204';

  const currentResolved = resolveProxyChain(snap.proxies, groupName);
  const currentLeaf = currentResolved?.leafName || null;

  onProgress({
    stage: 'start',
    groupName,
    concurrency: workerCount,
    intervalMs: safeInterval,
    timeoutMs: safeTimeout,
    testUrl: safeUrl,
    total: candidates.length,
    currentLeaf,
    message: `正在限速测速「${groupName}」共 ${candidates.length} 个节点（${workerCount} 并发 · 间隔 ${safeInterval}ms）...`,
  });

  const rows = [];
  let nextIdx = 0;
  let completedCount = 0;
  let okCount = 0;
  let failCount = 0;
  let consecutiveFails = 0;
  let consecutiveTimeouts = 0;
  let circuitBroken = false;
  let circuitReason = null;

  const sortRows = (list) => [...list].sort((a, b) => {
    if (a.ok !== b.ok) return a.ok ? -1 : 1;
    if (a.ok && b.ok && a.delay !== b.delay) return a.delay - b.delay;
    return a.nodeName.localeCompare(b.nodeName, 'zh-CN');
  });

  const testOne = async (nodeName) => {
    const apiPath = `/proxies/${encodeURIComponent(nodeName)}/delay?timeout=${safeTimeout}&url=${encodeURIComponent(safeUrl)}`;
    try {
      const res = await mihomoRequest(cfg, 'GET', apiPath, null, safeTimeout + 2500);
      const delay = typeof res.data?.delay === 'number' && res.data.delay > 0 ? res.data.delay : null;
      if (delay !== null) {
        return {
          nodeName,
          nodeType: snap.proxies[nodeName]?.type || 'Unknown',
          ok: true,
          delay,
          error: null,
          isCurrent: nodeName === currentLeaf,
        };
      }
      return {
        nodeName,
        nodeType: snap.proxies[nodeName]?.type || 'Unknown',
        ok: false,
        delay: null,
        error: '无有效延迟返回',
        isCurrent: nodeName === currentLeaf,
      };
    } catch (err) {
      let reason = '超时 / 不可用';
      if (err?.httpStatus === 504) reason = '测速超时 (504)';
      else if (err?.httpStatus === 503) reason = '节点不可用 (503)';
      else if (err?.httpStatus === 408) reason = '请求超时 (408)';
      else if (err?.message && /超时|timeout/i.test(err.message)) reason = '请求超时';
      return {
        nodeName,
        nodeType: snap.proxies[nodeName]?.type || 'Unknown',
        ok: false,
        delay: null,
        error: reason,
        isCurrent: nodeName === currentLeaf,
      };
    }
  };

  const runWorker = async (workerIdx) => {
    // Stagger initial worker start so even the first batch doesn't burst at t=0
    if (workerIdx > 0) {
      const stagger = Math.min(250, Math.max(80, Math.floor((safeInterval || 200) / workerCount))) * workerIdx;
      await sleepAbortable(stagger, signal);
    }

    while (!signal?.aborted && !circuitBroken) {
      const idx = nextIdx;
      if (idx >= candidates.length) break;
      nextIdx += 1;

      const nodeName = candidates[idx];
      const row = await testOne(nodeName);
      if (signal?.aborted) break;

      rows.push(row);
      completedCount += 1;
      if (row.ok) {
        okCount += 1;
        consecutiveFails = 0;
        consecutiveTimeouts = 0;
      } else {
        failCount += 1;
        consecutiveFails += 1;
        if (String(row.error || '').includes('504') || String(row.error || '').includes('超时')) {
          consecutiveTimeouts += 1;
        } else {
          consecutiveTimeouts = 0;
        }
      }

      onProgress({
        stage: 'node_done',
        index: completedCount,
        total: candidates.length,
        okCount,
        failCount,
        row,
        message: `已测 ${completedCount}/${candidates.length}（可用 ${okCount} · 失败 ${failCount}）· 最近：${nodeName} ${row.ok ? `${row.delay}ms` : row.error}`,
      });

      // Circuit breaker: if 6+ consecutive timeouts happen with 0 successes (or 8+ consecutive timeouts mid-run),
      // the airport entry IP itself is currently blackholed/blocked on this network — stop hammering immediately.
      if (!circuitBroken && ((okCount === 0 && consecutiveTimeouts >= 6) || consecutiveTimeouts >= 8)) {
        circuitBroken = true;
        circuitReason = `连续 ${consecutiveTimeouts} 个节点全部超时（504），当前网络到该机场入口 IP 已触发限流或链路黑洞，已自动熔断停止。建议等待 2~3 分钟后减少筛选范围重试，或切换其它订阅。`;
        break;
      }

      if (nextIdx < candidates.length && !signal?.aborted && !circuitBroken) {
        // Gentle automatic cooldown if multiple consecutive timeouts suggest temporary rate limiting
        const cooldown = consecutiveFails >= 3 ? Math.max(safeInterval, 1200) : safeInterval;
        await sleepAbortable(cooldown, signal);
      }
    }
  };

  await Promise.all(Array.from({ length: workerCount }, (_, i) => runWorker(i)));

  const sorted = sortRows(rows);
  const result = {
    ok: true,
    stage: 'done',
    groupName,
    testedCount: rows.length,
    total: candidates.length,
    okCount,
    failCount,
    elapsedMs: Date.now() - startedAt,
    aborted: Boolean(signal?.aborted),
    circuitBroken,
    circuitReason,
    sorted,
  };
  onProgress(result);
  return result;
}
