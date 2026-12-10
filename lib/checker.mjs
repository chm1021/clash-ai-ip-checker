import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  readClashVergeConfig,
  getMihomoSnapshot,
  resolveProxyChain,
  detectKeyGroups,
  proxyFetch,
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

  // 2. Fallback to api4.ipify.org if IPPure didn't yield IPv4
  if (!ipv4) {
    try {
      const res = await proxyFetch('https://api4.ipify.org?format=json', {
        proxyPort,
        timeout: 7000,
        headers: { 'User-Agent': HONEST_UA },
      });
      if (res.status === 200) {
        const json = JSON.parse(res.body);
        if (json?.ip && isIPv4(json.ip)) ipv4 = json.ip;
      }
    } catch (err) {
      ipv4Error = err.message;
    }
  }

  // 3. Second fallback: Cloudflare trace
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
 * Fetch purity intelligence for a specific IP (with 30-min local cache & multi-source fallback).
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

  // Run ip-api.com (fast, reliable) and ipok.io (optional) in parallel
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
function evaluateAiRisk({ egress, purity, ipv6Geo, probes = [] }) {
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

/**
 * Get current Clash Verge status snapshot without probing external IPs.
 */
export async function getDashboardStatus() {
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);
  const detected = detectKeyGroups(snap.proxies, snap.matchGroup);

  const groups = detected.keyGroups.map((g) => {
    const resolved = resolveProxyChain(snap.proxies, g.name);
    return {
      ...g,
      ...resolved,
    };
  });

  return {
    ok: true,
    mode: snap.mode,
    mixedPort: snap.mixedPort,
    ipv6Enabled: snap.ipv6,
    matchGroup: snap.matchGroup,
    activePipe: snap.activePipe,
    groups,
    allSelectableGroups: detected.allSelectableGroups,
    allLeafNodes: detected.allLeafNodes,
    cache: getCacheStats(),
  };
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
 * Scan all key groups (Ai+, Google, 手动选择, MATCH) with deduplication + live AI probes.
 */
export async function scanKeyGroups({ forceRefresh = false, useIpok = true } = {}) {
  const startedAt = Date.now();
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);
  const detected = detectKeyGroups(snap.proxies, snap.matchGroup);

  const groupInfos = detected.keyGroups.map((g) => ({
    ...g,
    ...resolveProxyChain(snap.proxies, g.name),
  }));

  // 1. Run natural live probes for Ai+ and Google in parallel (zero switching!)
  const hasAiGroup = groupInfos.some((g) => g.kind === 'ai');
  const hasGoogleGroup = groupInfos.some((g) => g.kind === 'google');

  const [aiProbes, googleProbes] = await Promise.all([
    hasAiGroup ? probeAiServices(snap.mixedPort) : Promise.resolve([]),
    hasGoogleGroup ? probeGoogleServices(snap.mixedPort) : Promise.resolve([]),
  ]);

  // 2. Deduplicate unique leaf nodes:
  //    Phase A: collect egress IPs sequentially (only brief MATCH switch when needed)
  //    Phase B: fetch purity intelligence in parallel across all unique IPs (no switching)
  const uniqueLeaves = [...new Set(groupInfos.map((g) => g.leafName))];
  const egressMap = new Map();
  const currentMatchResolved = snap.matchGroup
    ? resolveProxyChain(snap.proxies, snap.matchGroup)
    : null;

  for (const leafName of uniqueLeaves) {
    if (leafName === 'DIRECT') {
      egressMap.set(leafName, { ipv4: null, ipv6: null, error: '当前为直连 (DIRECT)，未走代理节点' });
      continue;
    }
    let egress;
    if (snap.mode === 'global' || (currentMatchResolved && currentMatchResolved.leafName === leafName)) {
      egress = await detectEgressViaCurrentMatch(snap.mixedPort);
    } else if (snap.matchGroup) {
      egress = await withTemporaryMatchProxy(cfg, snap.matchGroup, leafName, async () => {
        return await detectEgressViaCurrentMatch(snap.mixedPort);
      });
    } else {
      egress = { ipv4: null, ipv6: null, error: '未找到 MATCH 兜底分组' };
    }
    egressMap.set(leafName, egress);
  }

  const leafResults = new Map();
  await Promise.all(uniqueLeaves.map(async (leafName) => {
    const egress = egressMap.get(leafName);
    if (leafName === 'DIRECT') {
      leafResults.set(leafName, { leafName, isDirect: true, egress, purity: null, ipv6Geo: null });
      return;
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
    leafResults.set(leafName, { leafName, isDirect: false, egress, purity, ipv6Geo });
  }));

  // 3. Assemble per-group reports
  const results = groupInfos.map((g) => {
    const leafData = leafResults.get(g.leafName);
    const probes = g.kind === 'ai' ? aiProbes : g.kind === 'google' ? googleProbes : [];
    const assessment = evaluateAiRisk({
      egress: leafData.egress,
      purity: leafData.purity,
      ipv6Geo: leafData.ipv6Geo,
      probes,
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
