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

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const HONEST_UA = 'clash-ai-ip-checker/1.0 (+local-tool)';

// Regions where OpenAI / Claude / Gemini are commonly restricted or blocked
const AI_BLOCKED_COUNTRIES = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'CU', 'SY', 'VE', 'AF']);

let memoryCache = null;
let latestIpokQuota = null;
const inFlightPurity = new Map();

function ensureCacheLoaded() {
  if (memoryCache !== null) return memoryCache;
  memoryCache = {};
  try {
    if (fs.existsSync(CACHE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        memoryCache = parsed.entries || {};
        latestIpokQuota = parsed.latestIpokQuota || null;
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
      updatedAt: Date.now(),
      latestIpokQuota,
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
    if (cache[key] && now - cache[key].cachedAt < CACHE_TTL_MS) {
      validCount += 1;
    }
  }
  return {
    validCount,
    ttlMinutes: Math.round(CACHE_TTL_MS / 60000),
    ipokQuota: latestIpokQuota,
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
 * Fetch purity intelligence for a specific IP (with 30-min local cache,
 * in-flight deduplication for concurrent workers, and multi-source fallback).
 */
async function fetchIpPurity(ip, { proxyPort, forceRefresh = false, useIpok = true } = {}) {
  if (!ip) return null;
  const cache = ensureCacheLoaded();
  const cached = cache[ip];

  if (!forceRefresh && cached && (Date.now() - cached.cachedAt < CACHE_TTL_MS)) {
    const hasWantedIpok = !useIpok || Boolean(cached.ipok && cached.ipok.ok);
    if (hasWantedIpok) {
      return {
        ...cached,
        fromCache: true,
        cacheAgeMinutes: Math.max(0, Math.round((Date.now() - cached.cachedAt) / 60000)),
      };
    }
  }

  const dedupKey = `${ip}|${useIpok ? '1' : '0'}`;
  if (!forceRefresh && inFlightPurity.has(dedupKey)) {
    return await inFlightPurity.get(dedupKey);
  }

  const promise = (async () => {
    const tasks = [
      // ip-api.com
      (async () => {
        try {
          const res = await proxyFetch(
            `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,country,countryCode,regionName,city,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query`,
            { proxyPort, timeout: 9000, headers: { 'User-Agent': HONEST_UA } },
          );
          const json = JSON.parse(res.body);
          if (json?.status === 'success') {
            return { ok: true, elapsedMs: res.elapsedMs, data: json };
          }
          return { ok: false, error: json?.message || `HTTP ${res.status}` };
        } catch (err) {
          return { ok: false, error: err.message };
        }
      })(),

      // ipok.io
      (async () => {
        if (!useIpok) {
          return { ok: false, skipped: true, error: '已关闭 ipok.io 查询' };
        }
        try {
          const res = await proxyFetch(
            `https://ipok.io/api/ip?ip=${encodeURIComponent(ip)}`,
            { proxyPort, timeout: 14000, headers: { 'User-Agent': HONEST_UA } },
          );
          if (res.status === 429) {
            return { ok: false, rateLimited: true, error: 'ipok.io 触发限流 (HTTP 429)，已自动降级到备用库' };
          }
          if (res.status !== 200) {
            let msg = `HTTP ${res.status}`;
            try {
              const j = JSON.parse(res.body);
              if (j?.error) msg = j.error;
            } catch { /* ignore */ }
            return { ok: false, error: msg };
          }
          const json = JSON.parse(res.body);
          if (json?.quota) {
            latestIpokQuota = {
              ...json.quota,
              observedAt: Date.now(),
            };
          }
          const sourcesSummary = (json.sources || []).map((s) => ({
            source: s.source,
            ok: Boolean(s.ok),
            risk: typeof s.risk === 'number' ? s.risk : null,
            stale: Boolean(s.stale),
            flags: s.flags || {},
          }));

          return {
            ok: true,
            elapsedMs: res.elapsedMs,
            data: {
              geo: json.geo || null,
              ipType: json.ipType || null,
              usageType: json.usageType || null,
              nativeType: json.nativeType || null,
              risk: typeof json.risk === 'number' ? json.risk : null,
              weightedAvg: typeof json.riskBreakdown?.weightedAvg === 'number' ? json.riskBreakdown.weightedAvg : null,
              floors: json.riskBreakdown?.floors || [],
              signals: json.signals || [],
              sharedUsers: json.sharedUsers || null,
              segment: json.segment || null,
              blocklist: json.blocklist || null,
              services: json.services || [],
              intel: json.intel || null,
              geoAlt: json.geoAlt || null,
              sources: sourcesSummary,
              quota: json.quota || null,
            },
          };
        } catch (err) {
          return { ok: false, error: err.message };
        }
      })(),
    ];

    const [ipApi, ipok] = await Promise.all(tasks);

    const entry = {
      ip,
      cachedAt: Date.now(),
      ipApi,
      ipok,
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
  const [chatgptTrace, openaiApi, claudeTrace, claudePage] = await Promise.all([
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
          name: 'ChatGPT 网页入口',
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
        return { name: 'ChatGPT 网页入口', ok: false, error: err.message, detail: err.message };
      }
    })(),

    // 2. OpenAI API reachability (401 = allowed, 403 = IP/region blocked)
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

    // 3. Claude Cloudflare trace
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

    // 4. Claude homepage region/WAF check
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
              ? '非浏览器请求触发 CF 盾 (403，浏览器正常访问请结合地区和纯净度判断)'
              : `可达 (HTTP ${res.status})`,
        };
      } catch (err) {
        return { name: 'Claude 页面风控', ok: false, error: err.message, detail: err.message };
      }
    })(),
  ]);

  return [chatgptTrace, openaiApi, claudeTrace, claudePage];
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
 * Evaluate AI Risk based on all collected intelligence (5 dimensions).
 */
function evaluateAiRisk({ egress, purity, ipv6Geo, probes = [], isDirect = false, isReject = false }) {
  if (isDirect) {
    return {
      level: 'low',
      label: '直连 (DIRECT)',
      score: 0,
      primaryCountry: 'DIRECT',
      reasons: [],
      positives: ['当前分组走本地直连，不经过代理节点、不消耗订阅流量'],
    };
  }
  if (isReject) {
    return {
      level: 'medium',
      label: '拦截 (REJECT)',
      score: 0,
      primaryCountry: '',
      reasons: ['当前分组设置为拦截 (REJECT)'],
      positives: [],
    };
  }

  const reasons = [];
  const positives = [];
  let level = 'low'; // 'low' | 'medium' | 'high'
  let score = 0; // 0 (best) .. 100 (worst)

  const escalate = (target) => {
    const rank = { low: 0, medium: 1, high: 2 };
    if (rank[target] > rank[level]) level = target;
  };

  const ipok = purity?.ipok?.ok ? purity.ipok.data : null;
  const ipApi = purity?.ipApi?.ok ? purity.ipApi.data : null;
  const ippure = egress?.ippure || null;

  if (!egress?.ipv4) {
    return {
      level: 'high',
      label: '无法检测',
      score: 100,
      reasons: [`无法通过该节点获取出口 IP: ${egress?.error || '连接失败'}`],
      positives: [],
    };
  }

  // 1. Country / Region Compliance
  const countries = new Set(
    [
      ipok?.geo?.countryCode,
      ipok?.geoAlt?.countryCode,
      ippure?.countryCode,
      ipApi?.countryCode,
    ]
      .filter(Boolean)
      .map((c) => String(c).toUpperCase()),
  );

  for (const probe of probes) {
    if (probe.loc) countries.add(String(probe.loc).toUpperCase());
    if (probe.detectedRegion) countries.add(String(probe.detectedRegion).toUpperCase());
  }

  const primaryCountry = (
    ipok?.geo?.countryCode
    || ippure?.countryCode
    || ipApi?.countryCode
    || ''
  ).toUpperCase();

  const hitBlockedCountry = [...countries].find((c) => AI_BLOCKED_COUNTRIES.has(c));
  if (hitBlockedCountry) {
    escalate('high');
    score = Math.max(score, 90);
    reasons.push(`地区红线：检测到 AI 不支持/受限地区 (${hitBlockedCountry})，极易报错 403 或触发账号风控`);
  } else if (primaryCountry) {
    positives.push(`出口地区为 ${primaryCountry}，属于主流 AI 支持地区`);
  }

  if (countries.size > 1) {
    escalate('medium');
    score = Math.max(score, 45);
    reasons.push(`多库地区不一致 (${[...countries].join(' / ')})，可能存在广播漂移或定位偏差`);
  }

  // 2. IP Type (Residential / ISP vs Hosting / Datacenter)
  const ipType = ipok?.ipType || (ippure?.isResidential === true ? 'residential' : ipApi?.hosting ? 'hosting' : 'unknown');
  const isHosting = ipType === 'hosting' || ipApi?.hosting === true;
  const companyHosting = ipok?.intel?.company?.type === 'hosting';
  const asnIsp = ipok?.intel?.asn?.type === 'isp';

  if (ipType === 'residential' && !isHosting && !companyHosting) {
    positives.push('识别为住宅/家宽 IP，对 ChatGPT / Claude / Gemini 友好');
  } else if (ipType === 'residential' && companyHosting && asnIsp) {
    score = Math.max(score, 28);
    positives.push('ASN 为正规 ISP 且多数库判为住宅/商宽（仅个别库标注服务器托管子段，实际表现通常较好）');
  } else if (isHosting) {
    escalate('medium');
    score = Math.max(score, 55);
    reasons.push('识别为机房/托管 IP (Hosting)，ChatGPT / Claude 较易弹验证或触发隐性降智');
  }

  // 3. Risk / Fraud Scores & Abuse / Proxy Flags
  const ipokRisk = typeof ipok?.risk === 'number' ? ipok.risk : null;
  const ipokWeighted = typeof ipok?.weightedAvg === 'number' ? ipok.weightedAvg : null;
  const ippureScore = typeof ippure?.fraudScore === 'number' ? ippure.fraudScore : null;

  // Compute representative risk score
  const riskCandidates = [];
  if (ipokRisk !== null) {
    // If ipok weightedAvg is very low (<=10) and only contextual hosting floor raised it to 35, temper it slightly
    const effectiveIpok = (ipokWeighted !== null && ipokWeighted <= 10 && ipokRisk === 35 && ipType === 'residential')
      ? 22
      : ipokRisk;
    riskCandidates.push(effectiveIpok);
  }
  if (ippureScore !== null) riskCandidates.push(ippureScore);
  if (riskCandidates.length > 0) {
    const avg = Math.round(riskCandidates.reduce((a, b) => a + b, 0) / riskCandidates.length);
    score = Math.max(score, avg);
  }

  // Check hard security flags across sources
  const hardFlags = new Set();
  if (ipApi?.proxy) hardFlags.add('Proxy');
  if (ipok?.sources) {
    for (const src of ipok.sources) {
      if (!src.ok) continue;
      if (src.flags?.tor) hardFlags.add('Tor');
      if (src.flags?.vpn) hardFlags.add('VPN');
      if (src.flags?.proxy) hardFlags.add('Proxy');
      if (src.flags?.abuser) hardFlags.add('Abuser(滥用)');
    }
  }
  if (ipok?.blocklist?.listed?.length > 0) {
    hardFlags.add(`黑名单(${ipok.blocklist.listed.join(',')})`);
  }

  if (hardFlags.size > 0) {
    escalate('high');
    score = Math.max(score, 75);
    reasons.push(`命中高危风险标记: ${[...hardFlags].join('、')}`);
  } else {
    positives.push('未命中 VPN / Proxy / Tor / Abuse 黑名单标记');
  }

  if (score >= 65) {
    escalate('high');
    reasons.push(`综合纯净度风险分偏高 (${score}/100)，不建议用于主力 AI 账号`);
  } else if (score >= 38) {
    escalate('medium');
    reasons.push(`综合纯净度风险分中等 (${score}/100)，日常可用但建议关注是否频繁弹验证`);
  } else {
    positives.push(`综合纯净度风险分较低 (${score}/100)`);
  }

  // 4. Native vs Broadcast
  const isBroadcast = ipok?.nativeType === 'broadcast' || ippure?.isBroadcast === true;
  if (isBroadcast) {
    escalate('medium');
    reasons.push('检测到广播 IP（非本土原生），部分 AI/流媒体可能误判归属地');
  } else if (ipok?.nativeType === 'native' || ippure?.isBroadcast === false) {
    positives.push('本土原生 IP，归属地稳定');
  }

  // 5. IPv6 consistency / leak check
  if (egress.ipv6) {
    const v6Country = ipv6Geo?.countryCode?.toUpperCase() || null;
    if (v6Country && AI_BLOCKED_COUNTRIES.has(v6Country)) {
      escalate('high');
      reasons.push(`IPv6 泄漏风险：检测到 IPv6 出口位于 ${v6Country} (${egress.ipv6})，可能导致绕过或封号`);
    } else if (v6Country && primaryCountry && v6Country !== primaryCountry) {
      escalate('medium');
      reasons.push(`IPv4 (${primaryCountry}) 与 IPv6 (${v6Country}) 地区不一致，建议统一或关闭 IPv6`);
    } else {
      positives.push(`IPv6 出口一致 (${v6Country || '已检测'})`);
    }
  } else {
    positives.push('仅 IPv4 出口，无 IPv6 跨区泄漏风险');
  }

  // 6. Live AI probe checks
  for (const probe of probes) {
    if (probe.blocked) {
      escalate('high');
      score = Math.max(score, 85);
      reasons.push(`${probe.name} 实测被拒/地区不支持：${probe.detail}`);
    } else if (probe.captcha || probe.challenge) {
      escalate('medium');
      score = Math.max(score, 55);
      reasons.push(`${probe.name} 触发风控验证：${probe.detail}`);
    } else if (probe.songZhong) {
      escalate('high');
      score = Math.max(score, 85);
      reasons.push(`${probe.name}：${probe.detail}`);
    } else if (probe.ok) {
      positives.push(`${probe.name} 实测可达 (${probe.elapsedMs}ms)`);
    }
  }

  const labelMap = {
    low: '推荐 · 低风险',
    medium: '谨慎使用 · 中风险',
    high: '高风险 · 不推荐',
  };

  return {
    level,
    label: labelMap[level],
    score,
    primaryCountry,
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
 * Call ipok.io official batch endpoint (up to 256 IPs per request, fast_estimate mode).
 * Does NOT consume the 15/day full arbitraryLookup commercial quota.
 */
async function fetchIpokBatch(ips, { proxyPort } = {}) {
  const uniqueIps = [...new Set((ips || []).filter(isIPv4))];
  if (!uniqueIps.length) return { ok: true, map: new Map(), scoreMethod: null };

  const resultMap = new Map();
  const chunkSize = 100;
  let scoreMethod = null;
  let lastError = null;

  for (let i = 0; i < uniqueIps.length; i += chunkSize) {
    const chunk = uniqueIps.slice(i, i + chunkSize);
    const url = `https://ipok.io/api/batch?q=${encodeURIComponent(chunk.join(','))}`;
    try {
      const res = await proxyFetchRetry(url, {
        proxyPort,
        timeout: 18000,
        headers: { 'User-Agent': HONEST_UA },
      }, 1);
      if (res.status === 429) {
        lastError = 'ipok.io 批量接口触发限流 (HTTP 429)，已自动仅按 IPPure 排序';
        break;
      }
      if (res.status !== 200) {
        lastError = `ipok.io 批量接口返回 HTTP ${res.status}`;
        continue;
      }
      const json = JSON.parse(res.body);
      scoreMethod = json.scoreMethod || null;
      for (const item of json.results || []) {
        if (item && item.ip && item.ok) {
          resultMap.set(item.ip, item);
        }
      }
    } catch (err) {
      lastError = friendlyNetError(err);
    }
  }

  return {
    ok: resultMap.size > 0,
    map: resultMap,
    scoreMethod,
    error: lastError,
  };
}

/**
 * Compute composite AI suitability score (0 best .. 100 worst) for batch ranking.
 */
function evaluateBatchItem({ egress, ipokBatch }) {
  if (!egress?.ipv4) {
    return {
      level: 'high',
      label: '连接失败',
      score: 100,
      failed: true,
      countryCode: '',
      ipType: 'unknown',
      isNative: null,
      flags: [],
      summary: egress?.error || '无法获取出口 IP',
    };
  }

  const ippure = egress.ippure || null;
  const cc1 = (ipokBatch?.countryCode || '').toUpperCase();
  const cc2 = (ippure?.countryCode || '').toUpperCase();
  const countryCode = cc1 || cc2 || '';

  const flags = [];
  if (ipokBatch?.vpn) flags.push('VPN');
  if (ipokBatch?.proxy) flags.push('Proxy');
  if (ipokBatch?.tor) flags.push('Tor');
  if (ipokBatch?.abuse) flags.push('Abuse');

  const isHosting = ipokBatch?.hosting === true
    || ipokBatch?.type === 'hosting'
    || (ippure?.isResidential === false && ipokBatch?.type !== 'residential');

  const ipType = isHosting
    ? 'hosting'
    : (ipokBatch?.type === 'residential' || ippure?.isResidential === true)
      ? 'residential'
      : (ipokBatch?.type || 'unknown');

  const isNative = ippure?.isBroadcast === false
    ? true
    : ippure?.isBroadcast === true
      ? false
      : null;

  const ipokRisk = typeof ipokBatch?.risk === 'number' ? ipokBatch.risk : null;
  const ippureScore = typeof ippure?.fraudScore === 'number' ? ippure.fraudScore : null;

  let score = 25;
  if (ipokRisk !== null && ippureScore !== null) {
    score = Math.round(ipokRisk * 0.55 + ippureScore * 0.45);
  } else if (ipokRisk !== null) {
    score = ipokRisk;
  } else if (ippureScore !== null) {
    score = ippureScore;
  }

  const notes = [];
  const isBlockedRegion = (cc1 && AI_BLOCKED_COUNTRIES.has(cc1)) || (cc2 && AI_BLOCKED_COUNTRIES.has(cc2));
  if (isBlockedRegion) {
    score = Math.max(score, 92);
    notes.push(`地区受限 (${countryCode})`);
  }

  if (cc1 && cc2 && cc1 !== cc2) {
    score = Math.min(100, Math.max(score + 12, 48));
    notes.push(`定位分歧 (${cc1}/${cc2})`);
  }

  if (flags.length > 0) {
    score = Math.min(100, Math.max(score + 20, 65));
    notes.push(`命中 ${flags.join('/')}`);
  }

  if (isHosting) {
    score = Math.min(100, Math.max(score + 15, 45));
    notes.push('机房 IP');
  }

  if (isNative === false) {
    score = Math.min(100, score + 10);
    notes.push('广播 IP');
  }

  score = Math.max(0, Math.min(100, Math.round(score)));

  let level = 'low';
  let label = '推荐';
  if (isBlockedRegion || score >= 60) {
    level = 'high';
    label = isBlockedRegion ? '地区受限' : '高风险';
  } else if (score >= 30) {
    level = 'medium';
    label = '谨慎可用';
  }

  return {
    level,
    label,
    score,
    failed: false,
    countryCode,
    ipType,
    isNative,
    flags,
    summary: notes.length ? notes.join(' · ') : '干净住宅/ISP，适合 AI 使用',
  };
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
    message: `正在并发检测「${groupName}」中的 ${targets.length} 个节点（${workerCount} 并发 · ${isFullMode ? '单 IP 完整评分' : '快速估算模式'}）...`,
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

    let row;
    if (isFullMode) {
      const purity = egress.ipv4
        ? await fetchIpPurity(egress.ipv4, { proxyPort: snap.mixedPort, forceRefresh, useIpok: true })
        : null;
      const assessment = evaluateAiRisk({ egress, purity, ipv6Geo: null, probes: [] });
      const ipok = purity?.ipok?.ok ? purity.ipok.data : null;
      const ipApi = purity?.ipApi?.ok ? purity.ipApi.data : null;
      const ippure = egress?.ippure || null;

      const ipType = ipok?.ipType
        || (ipApi?.hosting ? 'hosting' : ippure?.isResidential === true ? 'residential' : ippure?.isResidential === false ? 'hosting' : 'unknown');
      const isNative = ipok?.nativeType === 'native' || ippure?.isBroadcast === false
        ? true
        : (ipok?.nativeType === 'broadcast' || ippure?.isBroadcast === true ? false : null);

      const flags = [];
      if (ipApi?.proxy) flags.push('Proxy');
      if (ipok?.sources) {
        const s = new Set(flags);
        for (const src of ipok.sources) {
          if (!src.ok) continue;
          if (src.flags?.vpn) s.add('VPN');
          if (src.flags?.proxy) s.add('Proxy');
          if (src.flags?.tor) s.add('Tor');
          if (src.flags?.abuser) s.add('Abuse');
        }
        flags.splice(0, flags.length, ...s);
      }

      row = {
        nodeName,
        nodeType: snap.proxies[nodeName]?.type || 'Unknown',
        mode: 'full',
        egress,
        purity,
        assessment,
        failed: !egress?.ipv4,
        score: assessment.score,
        level: assessment.level,
        label: assessment.label,
        countryCode: assessment.primaryCountry || ipok?.geo?.countryCode || ippure?.countryCode || ipApi?.countryCode || '',
        country: ipok?.geo?.country || ippure?.country || ipApi?.country || '',
        city: ipok?.geo?.city || ippure?.city || ipApi?.city || '',
        asn: ipok?.geo?.asn || ippure?.asn || (ipApi?.as ? ipApi.as.split(' ')[0] : ''),
        isp: ipok?.geo?.isp || ippure?.asOrganization || ipApi?.isp || '',
        ipType,
        isNative,
        ipokRisk: typeof ipok?.risk === 'number' ? ipok.risk : null,
        ippureScore: typeof ippure?.fraudScore === 'number' ? ippure.fraudScore : null,
        sharedUsers: ipok?.sharedUsers?.range || null,
        blocklistListed: ipok?.blocklist?.listed?.length ?? null,
        blocklistTotal: ipok?.blocklist?.total ?? null,
        fromCache: Boolean(purity?.fromCache),
        ipokError: purity?.ipok && !purity.ipok.ok ? purity.ipok.error : null,
        flags,
        summary: assessment.reasons.length ? assessment.reasons[0] : (assessment.positives[0] || '适合 AI 使用'),
      };
    } else {
      const a = evaluateBatchItem({ egress, ipokBatch: null });
      row = {
        nodeName,
        nodeType: snap.proxies[nodeName]?.type || 'Unknown',
        mode: 'fast',
        egress,
        ipokBatch: null,
        assessment: a,
        failed: a.failed,
        score: a.score,
        level: a.level,
        label: a.label,
        countryCode: a.countryCode,
        country: egress?.ippure?.country || '',
        city: egress?.ippure?.city || '',
        asn: egress?.ippure?.asn || '',
        isp: egress?.ippure?.asOrganization || '',
        ipType: a.ipType,
        isNative: a.isNative,
        ipokRisk: null,
        ippureScore: typeof egress?.ippure?.fraudScore === 'number' ? egress.ippure.fraudScore : null,
        sharedUsers: null,
        blocklistListed: null,
        blocklistTotal: null,
        fromCache: false,
        ipokError: null,
        flags: a.flags,
        summary: a.summary,
      };
    }

    if (signal?.aborted) {
      aborted = true;
      return;
    }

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

  // In fast mode, enrich all unique IPs with a single ipok.io/api/batch call
  const uniqueIps = [...new Set(collected.map((r) => r.egress?.ipv4).filter(Boolean))];
  let batchMeta = {
    mode: isFullMode ? 'full' : 'fast',
    uniqueIpCount: uniqueIps.length,
    error: null,
  };

  if (!isFullMode && uniqueIps.length > 0 && !signal?.aborted) {
    onProgress({
      stage: 'batch_start',
      uniqueIpCount: uniqueIps.length,
      message: `正在调用 ipok.io 批量快速估算 ${uniqueIps.length} 个去重出口 IP...`,
    });
    const batchRes = await fetchIpokBatch(uniqueIps, { proxyPort: snap.mixedPort });
    batchMeta.error = batchRes.error;
    for (const row of collected) {
      if (row.egress?.ipv4 && batchRes.map.has(row.egress.ipv4)) {
        const b = batchRes.map.get(row.egress.ipv4);
        row.ipokBatch = b;
        const a = evaluateBatchItem({ egress: row.egress, ipokBatch: b });
        row.assessment = a;
        row.score = a.score;
        row.level = a.level;
        row.label = a.label;
        row.countryCode = a.countryCode;
        row.country = b.country || row.country;
        row.city = b.city || row.city;
        row.asn = b.asn || row.asn;
        row.isp = b.isp || row.isp;
        row.ipType = a.ipType;
        row.ipokRisk = typeof b.risk === 'number' ? b.risk : null;
        row.flags = a.flags;
        row.summary = a.summary;
      }
    }
  }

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
 * Inspect one leaf node's egress IP + purity (temporarily pointing MATCH group if needed).
 */
async function inspectLeafNode(cfg, snap, leafName, { forceRefresh = false, useIpok = true } = {}) {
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
    egress.ipv4 ? fetchIpPurity(egress.ipv4, { proxyPort: snap.mixedPort, forceRefresh, useIpok }) : Promise.resolve(null),
    egress.ipv6
      ? (async () => {
          try {
            const res = await proxyFetch(
              `http://ip-api.com/json/${encodeURIComponent(egress.ipv6)}?fields=status,country,countryCode,isp`,
              { proxyPort: snap.mixedPort, timeout: 6000, headers: { 'User-Agent': HONEST_UA } },
            );
            const j = JSON.parse(res.body);
            return j?.status === 'success' ? j : null;
          } catch {
            return null;
          }
        })()
      : Promise.resolve(null),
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
 * pipelined concurrency, deduplication, and live AI/Google probes.
 */
export async function scanKeyGroups({ groups: requestedGroups = null, forceRefresh = false, useIpok = true } = {}) {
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

  // 2. Deduplicate unique leaf nodes and fetch egress + purity concurrently using race-free pipelined tunnels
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
        egress = { ipv4: fast.ipv4, ipv6: null, ippure: fast.ippure, error: fast.error };
      } else {
        egress = { ipv4: null, ipv6: null, error: `兜底分组「${snap.matchGroup || '无'}」不包含节点 ${leafName}` };
      }
    } catch (err) {
      egress = { ipv4: null, ipv6: null, error: friendlyNetError(err) };
    }

    const [purity, ipv6Geo] = await Promise.all([
      egress.ipv4 ? fetchIpPurity(egress.ipv4, { proxyPort: snap.mixedPort, forceRefresh, useIpok }) : Promise.resolve(null),
      Promise.resolve(null),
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
export async function testSingleNode(nodeName, { forceRefresh = false, useIpok = true } = {}) {
  const startedAt = Date.now();
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);

  if (!snap.proxies[nodeName]) {
    throw new Error(`订阅中未找到节点: ${nodeName}`);
  }

  const leafData = await inspectLeafNode(cfg, snap, nodeName, { forceRefresh, useIpok });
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
