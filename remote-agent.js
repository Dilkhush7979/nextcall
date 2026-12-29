const http = require('http');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const crypto = require('crypto');

if (process.platform !== 'win32') {
  console.error('The NexTalk remote-control helper currently requires Windows.');
  process.exit(1);
}

const PORT = 3011;
const origins = new Set((process.env.NEXTALK_ORIGINS || 'http://localhost:3001,http://127.0.0.1:3001')
  .split(',').map(value => value.trim()).filter(Boolean));
const computerName = os.hostname();
function getAddresses() {
  return Object.values(os.networkInterfaces()).flat()
    .filter(info => info && info.family === 'IPv4' && !info.internal).map(info => info.address);
}
const addresses = getAddresses();
const bridge = spawn('powershell.exe', [
  '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
  '-File', path.join(__dirname, 'remote-input-bridge.ps1')
], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
bridge.stderr.on('data', data => console.error(`[NexTalk input bridge] ${String(data).trim()}`));
let bridgeReady = false;
let bridgeOutput = '';
bridge.stdout.on('data', data => {
  bridgeOutput = (bridgeOutput + String(data)).slice(-256);
  if (bridgeOutput.includes('NEX_READY')) bridgeReady = true;
});
bridge.on('error', error => console.error(`Could not start the Windows input bridge: ${error.message}`));
bridge.on('exit', code => {
  bridgeReady = false;
  console.error(`NexTalk input bridge exited (${code}).`);
  process.exitCode = 1;
  if (server.listening) server.close();
});

let activeToken = null;
let tokenExpiry = 0;
let inputCount = 0;
let inputWindow = Date.now();
const sameToken = (left, right) => {
  if (typeof left !== 'string' || typeof right !== 'string' || left.length !== 64 || right.length !== 64) return false;
  return crypto.timingSafeEqual(Buffer.from(left), Buffer.from(right));
};

function send(res, status, body, origin) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...(origin ? { 'Access-Control-Allow-Origin': origin, 'Vary': 'Origin' } : {})
  });
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', part => {
      raw += part;
      if (raw.length > 4096) { reject(new Error('Request too large')); req.destroy(); }
    });
    req.on('end', () => {
      try { resolve(JSON.parse(raw || '{}')); }
      catch { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin || '';
  if (origin && !origins.has(origin)) { send(res, 403, { error: 'Origin not allowed' }); return; }
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      ...(origin ? { 'Access-Control-Allow-Origin': origin, 'Vary': 'Origin' } : {}),
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    });
    res.end(); return;
  }
  if (req.method === 'GET' && req.url === '/health') {
    send(res, 200, { ready: bridgeReady && bridge.exitCode === null, platform: 'windows', computerName, addresses: getAddresses() }, origin); return;
  }
  if (req.method !== 'POST') { send(res, 404, { error: 'Not found' }, origin); return; }

  try {
    const body = await readBody(req);
    if (req.url === '/arm') {
      if (!/^[a-f\d]{64}$/i.test(body.token || '')) { send(res, 400, { error: 'Invalid session token' }, origin); return; }
      activeToken = body.token;
      tokenExpiry = Date.now() + 3 * 60 * 60 * 1000;
      send(res, 200, { ready: true }, origin); return;
    }
    if (req.url === '/disarm') {
      if (sameToken(activeToken, body.token)) {
        bridge.stdin.write('{"type":"release"}\n');
        activeToken = null; tokenExpiry = 0;
      }
      send(res, 200, { ready: true }, origin); return;
    }
    if (req.url === '/input') {
      if (!sameToken(activeToken, body.token) || Date.now() > tokenExpiry) {
        activeToken = null; tokenExpiry = 0;
        send(res, 403, { error: 'Control session is not active' }, origin); return;
      }
      const now = Date.now();
      if (now - inputWindow >= 1000) { inputWindow = now; inputCount = 0; }
      if (++inputCount > 100) { send(res, 429, { error: 'Input rate exceeded' }, origin); return; }
      const input = body.input;
      if (!input || typeof input !== 'object') { send(res, 400, { error: 'Invalid input' }, origin); return; }
      bridge.stdin.write(`${JSON.stringify(input)}\n`);
      send(res, 202, { accepted: true }, origin); return;
    }
    send(res, 404, { error: 'Not found' }, origin);
  } catch (error) {
    if (!res.headersSent) send(res, 400, { error: error.message }, origin);
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`NexTalk remote-control helper on ${computerName}`);
  console.log(`Local endpoint: http://127.0.0.1:${PORT}`);
  console.log(`LAN addresses: ${addresses.join(', ') || 'none detected'}`);
  console.log(`Allowed app origins: ${[...origins].join(', ')}`);
  console.log('Control stays off until the screen owner approves a one-time session code.');
});

let shuttingDown = false;
function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  if (bridge.stdin.writable) bridge.stdin.end('{"type":"release"}\n');
  activeToken = null;
  if (server.listening) server.close();
  setTimeout(() => bridge.kill(), 1800).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
