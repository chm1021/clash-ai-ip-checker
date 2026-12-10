import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { exec } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  getDashboardStatus,
  scanKeyGroups,
  testSingleNode,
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
        forceRefresh: Boolean(body.forceRefresh),
        useIpok: body.useIpok !== false,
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
        useIpok: body.useIpok !== false,
      });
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
