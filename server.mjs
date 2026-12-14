import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { exec } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  getDashboardStatus,
  scanKeyGroups,
  testSingleNode,
  rankGroupNodes,
  speedtestGroupNodes,
  selectGroupNode,
  clearCache,
} from './lib/checker.mjs';
import { lookupRoute } from './lib/router.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT) || 18797;
const SHOULD_OPEN = process.argv.includes('--open');

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 1024 * 1024) {
        req.destroy();
        reject(new Error('请求体过大'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) return resolve({});
      try {
        resolve(JSON.parse(text));
      } catch {
        reject(new Error('无效的 JSON 请求体'));
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${HOST}:${PORT}`);
  const pathname = url.pathname;

  try {
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      const htmlPath = path.join(PUBLIC_DIR, 'index.html');
      const html = fs.readFileSync(htmlPath, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(html);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/status') {
      const status = await getDashboardStatus();
      sendJson(res, 200, status);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/scan-groups') {
      const body = await readJsonBody(req);
      const result = await scanKeyGroups({
        groups: Array.isArray(body.groups) ? body.groups : null,
        forceRefresh: Boolean(body.forceRefresh),
        includeDnsbl: body.includeDnsbl !== false && body.useIpok !== false,
      });
      sendJson(res, 200, result);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/test-node') {
      const body = await readJsonBody(req);
      if (!body.nodeName) {
        sendJson(res, 400, { ok: false, error: '请先选择要试测的节点' });
        return;
      }
      const result = await testSingleNode(String(body.nodeName), {
        forceRefresh: Boolean(body.forceRefresh),
        includeDnsbl: body.includeDnsbl !== false && body.useIpok !== false,
      });
      sendJson(res, 200, result);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/speedtest-group') {
      const groupName = url.searchParams.get('group') || '';
      const filter = url.searchParams.get('filter') || '';
      const concurrency = Number(url.searchParams.get('concurrency') || '3');
      const intervalMs = Number(url.searchParams.get('interval') || '400');
      const timeoutMs = Number(url.searchParams.get('timeout') || '5000');
      const testUrl = url.searchParams.get('url') || 'https://www.gstatic.com/generate_204';

      if (!groupName) {
        sendJson(res, 400, { ok: false, error: '请先选择要测速的分组' });
        return;
      }

      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });

      const controller = new AbortController();
      req.on('close', () => controller.abort());

      const sendEvent = (event, data) => {
        if (res.writableEnded) return;
        res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      };

      try {
        await speedtestGroupNodes({
          groupName,
          filter,
          concurrency,
          intervalMs,
          timeoutMs,
          testUrl,
          signal: controller.signal,
          onProgress: (ev) => sendEvent(ev.stage || 'progress', ev),
        });
      } catch (err) {
        sendEvent('error_msg', { ok: false, error: err.message || '分组限速测速失败' });
      } finally {
        if (!res.writableEnded) res.end();
      }
      return;
    }

    if (req.method === 'GET' && pathname === '/api/rank-group') {
      const groupName = url.searchParams.get('group') || '';
      const filter = url.searchParams.get('filter') || '';
      const limit = Number(url.searchParams.get('limit') || '0');
      const mode = url.searchParams.get('mode') === 'fast' ? 'fast' : 'full';
      const concurrency = Number(url.searchParams.get('concurrency') || '5');
      const forceRefresh = url.searchParams.get('forceRefresh') === '1';

      if (!groupName) {
        sendJson(res, 400, { ok: false, error: '请先选择要优选排序的分组' });
        return;
      }

      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });

      const controller = new AbortController();
      req.on('close', () => controller.abort());

      const sendEvent = (event, data) => {
        if (res.writableEnded) return;
        res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      };

      try {
        await rankGroupNodes({
          groupName,
          filter,
          limit,
          mode,
          concurrency,
          forceRefresh,
          signal: controller.signal,
          onProgress: (ev) => sendEvent(ev.stage || 'progress', ev),
        });
      } catch (err) {
        sendEvent('error_msg', { ok: false, error: err.message || '分组排序检测失败' });
      } finally {
        if (!res.writableEnded) res.end();
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/api/select-node') {
      const body = await readJsonBody(req);
      if (!body.groupName || !body.nodeName) {
        sendJson(res, 400, { ok: false, error: '缺少 groupName 或 nodeName' });
        return;
      }
      const result = await selectGroupNode(String(body.groupName), String(body.nodeName));
      sendJson(res, 200, result);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/route-lookup') {
      const body = await readJsonBody(req);
      if (!body.query || !String(body.query).trim()) {
        sendJson(res, 400, { ok: false, error: '请输入要查询的网址、域名或 IP' });
        return;
      }
      const result = await lookupRoute(String(body.query));
      sendJson(res, 200, result);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/clear-cache') {
      clearCache();
      sendJson(res, 200, { ok: true });
      return;
    }

    sendJson(res, 404, { ok: false, error: 'Not Found' });
  } catch (err) {
    console.error(`[API Error] ${req.method} ${pathname}:`, err.message);
    sendJson(res, 500, { ok: false, error: err.message || '服务器内部错误' });
  }
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.log(`端口 ${PORT} 已被占用，服务可能已在运行: http://${HOST}:${PORT}`);
    if (SHOULD_OPEN) {
      exec(`start "" "http://${HOST}:${PORT}"`);
    }
    process.exit(0);
  }
  console.error('启动服务失败:', err.message);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  const addr = `http://${HOST}:${PORT}`;
  console.log('====================================================');
  console.log('  Clash Verge AI 节点 IP 纯净度检测看板已启动');
  console.log(`  访问地址: ${addr}`);
  console.log('  按 Ctrl+C 可关闭服务');
  console.log('====================================================');
  if (SHOULD_OPEN) {
    exec(`start "" "${addr}"`);
  }
});
