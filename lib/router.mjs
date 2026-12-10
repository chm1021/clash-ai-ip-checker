import fs from 'node:fs';
import path from 'node:path';
import {
  readClashVergeConfig,
  getMihomoSnapshot,
  mihomoRequest,
  resolveProxyChain,
} from './clash.mjs';

const providerIndexCache = new Map();

const LAN_CIDRS_RAW = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '224.0.0.0/4',
  '255.255.255.255/32',
];

function ipv4ToInt(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    num = ((num << 8) | n) >>> 0;
  }
  return num;
}

function parseIpv4Cidr(cidrStr) {
  const clean = String(cidrStr || '').trim().replace(/^['"]|['"]$/g, '');
  const [ipPart, prefixPart] = clean.split('/');
  const ipInt = ipv4ToInt(ipPart);
  if (ipInt === null) return null;
  const prefix = prefixPart === undefined ? 32 : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return {
    net: (ipInt & mask) >>> 0,
    mask,
    raw: clean,
  };
}

const LAN_CIDRS = LAN_CIDRS_RAW.map(parseIpv4Cidr).filter(Boolean);

function matchIpv4CidrList(ipInt, cidrList) {
  if (ipInt === null || !cidrList || !cidrList.length) return null;
  for (const c of cidrList) {
    if (((ipInt & c.mask) >>> 0) === c.net) {
      return c.raw;
    }
  }
  return null;
}

/**
 * Parse rule-providers section from clash-verge.yaml.
 * Returns Map<providerName, { behavior, filePath }>.
 */
function parseRuleProvidersFromConfig(cfg) {
  const raw = fs.readFileSync(cfg.configPath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const providers = new Map();

  let inSection = false;
  let currentName = null;
  let currentObj = null;

  for (const line of lines) {
    if (!inSection) {
      if (/^rule-providers:\s*$/.test(line)) {
        inSection = true;
      }
      continue;
    }

    // Stop when hitting another top-level YAML key
    if (/^[A-Za-z0-9_-]+:\s*/.test(line)) {
      break;
    }

    // Provider name (2-space indented key)
    const nameMatch = line.match(/^  ([^#\s][^:]*):\s*$/);
    if (nameMatch) {
      if (currentName && currentObj) {
        providers.set(currentName, currentObj);
      }
      currentName = nameMatch[1].trim().replace(/^['"]|['"]$/g, '');
      currentObj = { behavior: 'classical', path: '' };
      continue;
    }

    if (currentObj) {
      const propMatch = line.match(/^    (behavior|path):\s*(.+?)\s*$/);
      if (propMatch) {
        const key = propMatch[1];
        const val = propMatch[2].replace(/^['"]|['"]$/g, '').trim();
        currentObj[key] = val;
      }
    }
  }

  if (currentName && currentObj) {
    providers.set(currentName, currentObj);
  }

  const resolved = new Map();
  for (const [name, info] of providers.entries()) {
    if (!info.path) continue;
    const filePath = path.isAbsolute(info.path)
      ? info.path
      : path.resolve(cfg.configDir, info.path);
    resolved.set(name, {
      name,
      behavior: (info.behavior || 'classical').toLowerCase(),
      filePath,
    });
  }
  return resolved;
}

/**
 * Load & index a rule-provider YAML file, cached by mtime.
 */
function getIndexedProvider(providerInfo) {
  if (!providerInfo || !fs.existsSync(providerInfo.filePath)) {
    return null;
  }

  const stat = fs.statSync(providerInfo.filePath);
  const cacheKey = `${providerInfo.filePath}|${providerInfo.behavior}`;
  const cached = providerIndexCache.get(cacheKey);
  if (cached && cached.mtimeMs === stat.mtimeMs) {
    return cached.index;
  }

  const index = {
    behavior: providerInfo.behavior,
    domains: new Set(),
    suffixes: new Set(),
    keywords: [],
    regexes: [],
    ipv4Cidrs: [],
    entryCount: 0,
  };

  const content = fs.readFileSync(providerInfo.filePath, 'utf8');
  const lines = content.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith('- ')) continue;
    const item = trimmed.slice(2).trim().replace(/^['"]|['"]$/g, '');
    if (!item || item.startsWith('#')) continue;
    index.entryCount += 1;

    if (providerInfo.behavior === 'ipcidr') {
      const cidr = parseIpv4Cidr(item);
      if (cidr) index.ipv4Cidrs.push(cidr);
      continue;
    }

    if (providerInfo.behavior === 'domain') {
      const lower = item.toLowerCase();
      if (lower.startsWith('+.')) {
        index.suffixes.add(lower.slice(2));
      } else if (lower.startsWith('.')) {
        index.suffixes.add(lower.slice(1));
      } else {
        index.domains.add(lower);
      }
      continue;
    }

    // classical behavior: TYPE,VALUE[,no-resolve]
    const parts = item.split(',');
    if (parts.length < 2) continue;
    const rType = parts[0].trim().toUpperCase();
    const rVal = parts[1].trim();
    if (!rVal) continue;

    if (rType === 'DOMAIN') {
      index.domains.add(rVal.toLowerCase());
    } else if (rType === 'DOMAIN-SUFFIX') {
      index.suffixes.add(rVal.toLowerCase().replace(/^\./, ''));
    } else if (rType === 'DOMAIN-KEYWORD') {
      index.keywords.push(rVal.toLowerCase());
    } else if (rType === 'DOMAIN-REGEX') {
      try {
        index.regexes.push({ re: new RegExp(rVal, 'i'), raw: rVal });
      } catch { /* ignore invalid regex */ }
    } else if (rType === 'IP-CIDR') {
      const cidr = parseIpv4Cidr(rVal);
      if (cidr) index.ipv4Cidrs.push(cidr);
    }
  }

  providerIndexCache.set(cacheKey, { mtimeMs: stat.mtimeMs, index });
  return index;
}

/**
 * Check a hostname against exact domain & suffix Sets in O(labels) time.
 */
function matchDomainInSets(host, domains, suffixes) {
  if (domains.has(host)) {
    return `DOMAIN,${host}`;
  }
  const labels = host.split('.');
  for (let i = 0; i < labels.length; i += 1) {
    const candidate = labels.slice(i).join('.');
    if (suffixes.has(candidate)) {
      return `DOMAIN-SUFFIX,${candidate}`;
    }
  }
  return null;
}

function matchProvider(index, { host, isIp, ipv4Int }) {
  if (!index) return null;

  if (!isIp && host) {
    const domHit = matchDomainInSets(host, index.domains, index.suffixes);
    if (domHit) return domHit;

    for (const kw of index.keywords) {
      if (host.includes(kw)) {
        return `DOMAIN-KEYWORD,${kw}`;
      }
    }
    for (const r of index.regexes) {
      if (r.re.test(host)) {
        return `DOMAIN-REGEX,${r.raw}`;
      }
    }
  }

  if (ipv4Int !== null && index.ipv4Cidrs.length) {
    const cidrHit = matchIpv4CidrList(ipv4Int, index.ipv4Cidrs);
    if (cidrHit) return `IP-CIDR,${cidrHit}`;
  }

  return null;
}

/**
 * Normalize user input (URL, domain, host:port, or IP) into clean host info.
 */
export function normalizeTargetInput(input) {
  let s = String(input || '').trim();
  if (!s) {
    throw new Error('请输入要查询的网站域名、网址或 IP，例如 gemini.google.com 或 https://ipok.io/');
  }

  // Strip surrounding quotes/spaces
  s = s.replace(/^['"]|['"]$/g, '').trim();

  let host = s;
  try {
    const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s) ? s : `https://${s}`;
    const u = new URL(withScheme);
    host = u.hostname;
  } catch {
    host = s.split('/')[0].split('?')[0].split('#')[0].split(':')[0];
  }

  host = host.toLowerCase().replace(/\.$/, '').trim();
  if (!host || /\s/.test(host)) {
    throw new Error(`无法解析目标地址: ${input}`);
  }

  const ipv4Int = ipv4ToInt(host);
  return {
    rawInput: input,
    host,
    isIp: ipv4Int !== null,
    ipv4Int,
  };
}

/**
 * Resolve domain's real IPv4 via Mihomo's built-in /dns/query endpoint (avoids fake-ip 198.18.x.x).
 */
async function resolveViaMihomoDns(cfg, host) {
  try {
    const res = await mihomoRequest(
      cfg,
      'GET',
      `/dns/query?name=${encodeURIComponent(host)}&type=A`,
      null,
      4000,
    );
    const answers = res.data?.Answer || [];
    for (const ans of answers) {
      if (ans.type === 1 && ans.data && ipv4ToInt(ans.data) !== null) {
        return ans.data;
      }
    }
  } catch {
    // Non-fatal: IP-based rules just won't have a resolved IP
  }
  return null;
}

/**
 * Evaluate a website / domain / IP against Clash Verge's live ordered rules.
 */
export async function lookupRoute(rawInput) {
  const target = normalizeTargetInput(rawInput);
  const cfg = readClashVergeConfig();
  const snap = await getMihomoSnapshot(cfg);
  const providersMap = parseRuleProvidersFromConfig(cfg);

  // Lazy DNS resolution via Mihomo (only if target is a domain and we encounter an IP/GeoIP rule)
  let dnsQueried = false;
  let resolvedIp = target.isIp ? target.host : null;
  let resolvedIpInt = target.ipv4Int;

  const ensureIpResolved = async () => {
    if (resolvedIpInt !== null || dnsQueried) return resolvedIpInt;
    dnsQueried = true;
    const ip = await resolveViaMihomoDns(cfg, target.host);
    if (ip) {
      resolvedIp = ip;
      resolvedIpInt = ipv4ToInt(ip);
    }
    return resolvedIpInt;
  };

  // Pre-find CN-IP provider if available (used for GEOIP,CN checks too)
  let cnIpIndex = null;
  for (const [pName, pInfo] of providersMap.entries()) {
    if (/cn[-_]?ip/i.test(pName) || pInfo.behavior === 'ipcidr') {
      cnIpIndex = getIndexedProvider(pInfo);
      if (cnIpIndex) break;
    }
  }

  const allMatches = [];
  const rules = snap.rules || [];

  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    const type = String(rule.type || '');
    const payload = String(rule.payload || '');
    const proxy = String(rule.proxy || '');
    const ruleIndex = i + 1;

    let matchedDetail = null;

    if (type === 'Domain') {
      if (!target.isIp && target.host === payload.toLowerCase()) {
        matchedDetail = `DOMAIN,${payload}`;
      }
    } else if (type === 'DomainSuffix') {
      const suf = payload.toLowerCase().replace(/^\./, '');
      if (!target.isIp && (target.host === suf || target.host.endsWith(`.${suf}`))) {
        matchedDetail = `DOMAIN-SUFFIX,${payload}`;
      }
    } else if (type === 'DomainKeyword') {
      if (!target.isIp && target.host.includes(payload.toLowerCase())) {
        matchedDetail = `DOMAIN-KEYWORD,${payload}`;
      }
    } else if (type === 'DomainRegex') {
      try {
        if (!target.isIp && new RegExp(payload, 'i').test(target.host)) {
          matchedDetail = `DOMAIN-REGEX,${payload}`;
        }
      } catch { /* ignore */ }
    } else if (type === 'IPCIDR') {
      const ipInt = await ensureIpResolved();
      const cidr = parseIpv4Cidr(payload);
      if (ipInt !== null && cidr && (((ipInt & cidr.mask) >>> 0) === cidr.net)) {
        matchedDetail = `IP-CIDR,${payload} (解析 IP: ${resolvedIp})`;
      }
    } else if (type === 'RuleSet') {
      const pInfo = providersMap.get(payload);
      const pIndex = getIndexedProvider(pInfo);
      if (pIndex) {
        if (pIndex.behavior === 'ipcidr') {
          const ipInt = await ensureIpResolved();
          const hit = matchProvider(pIndex, { host: target.host, isIp: true, ipv4Int: ipInt });
          if (hit) matchedDetail = `${hit} (规则集 ${payload}${resolvedIp ? ` · IP ${resolvedIp}` : ''})`;
        } else {
          // Check domain rules first; only resolve IP if this classical set has IP-CIDRs and domain didn't hit
          let hit = matchProvider(pIndex, { host: target.host, isIp: target.isIp, ipv4Int: resolvedIpInt });
          if (!hit && pIndex.ipv4Cidrs.length && allMatches.length === 0) {
            const ipInt = await ensureIpResolved();
            if (ipInt !== null) {
              hit = matchProvider(pIndex, { host: target.host, isIp: true, ipv4Int: ipInt });
            }
          }
          if (hit) matchedDetail = `${hit} (规则集 ${payload})`;
        }
      }
    } else if (type === 'GeoIP') {
      const code = payload.toUpperCase();
      if (code === 'LAN') {
        const ipInt = await ensureIpResolved();
        const lanHit = matchIpv4CidrList(ipInt, LAN_CIDRS);
        if (lanHit) matchedDetail = `GEOIP,LAN (${resolvedIp} 属于内网段 ${lanHit})`;
      } else if (code === 'CN') {
        const ipInt = await ensureIpResolved();
        if (ipInt !== null && cnIpIndex) {
          const cnHit = matchIpv4CidrList(ipInt, cnIpIndex.ipv4Cidrs);
          if (cnHit) matchedDetail = `GEOIP,CN (${resolvedIp} 属于国内段 ${cnHit})`;
        }
      }
    } else if (type === 'Match') {
      matchedDetail = 'MATCH (兜底规则，前面规则均未命中)';
    }

    if (matchedDetail) {
      const resolved = resolveProxyChain(snap.proxies, proxy);
      allMatches.push({
        ruleIndex,
        totalRules: rules.length,
        ruleType: type,
        rulePayload: payload,
        targetGroup: proxy,
        matchedDetail,
        chain: resolved.chain,
        leafName: resolved.leafName,
        leafType: resolved.leafType,
        isDirect: resolved.isDirect,
        isReject: resolved.isReject,
      });

      // Keep up to 6 matches (1 winner + up to 5 shadowed rules for explanation)
      if (allMatches.length >= 6) break;
    }
  }

  const winner = allMatches[0] || null;
  const shadowed = allMatches.slice(1);

  // Determine effective route considering current Clash mode (rule vs global vs direct)
  let effective = winner;
  let modeNote = null;
  if (snap.mode === 'global') {
    const gResolved = resolveProxyChain(snap.proxies, 'GLOBAL');
    effective = {
      targetGroup: 'GLOBAL',
      chain: gResolved.chain,
      leafName: gResolved.leafName,
      leafType: gResolved.leafType,
      isDirect: gResolved.isDirect,
      isReject: gResolved.isReject,
    };
    modeNote = '当前 Clash Verge 处于「全局模式」，所有网站实际都会走 GLOBAL 组；下方同时列出规则模式下的命中规则供参考。';
  } else if (snap.mode === 'direct') {
    effective = {
      targetGroup: 'DIRECT',
      chain: ['DIRECT'],
      leafName: 'DIRECT',
      leafType: 'Direct',
      isDirect: true,
      isReject: false,
    };
    modeNote = '当前 Clash Verge 处于「直连模式」，所有网站实际都会直接连接；下方同时列出规则模式下的命中规则供参考。';
  }

  return {
    ok: true,
    query: target.rawInput,
    host: target.host,
    isIp: target.isIp,
    resolvedIp,
    mode: snap.mode,
    modeNote,
    effective,
    winner,
    shadowed,
  };
}
