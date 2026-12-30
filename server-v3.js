const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { Server } = require('socket.io');
const crypto = require('crypto');

const HOST = '0.0.0.0';
const DEFAULT_PORT = Number(process.env.PORT) || 3001;
const INDEX_FILE = path.join(__dirname, 'index.html');
const ACCOUNT_FILE = process.env.ACCOUNT_DB_PATH || path.join(__dirname, 'data', 'accounts.json');
const TLS_KEY_PATH = process.env.TLS_KEY_PATH;
const TLS_CERT_PATH = process.env.TLS_CERT_PATH;
if (Boolean(TLS_KEY_PATH) !== Boolean(TLS_CERT_PATH)) throw new Error('Set both TLS_KEY_PATH and TLS_CERT_PATH to enable HTTPS.');
const tlsOptions = TLS_KEY_PATH ? { key: fs.readFileSync(TLS_KEY_PATH), cert: fs.readFileSync(TLS_CERT_PATH) } : null;

let accounts = new Map();
try {
  const savedAccounts = JSON.parse(fs.readFileSync(ACCOUNT_FILE, 'utf8'));
  accounts = new Map(Object.entries(savedAccounts));
} catch (error) {
  if (error.code === 'ENOENT') {
    accounts = new Map();
  } else {
    throw new Error(`Cannot read account database: ${error.message}. Restore a valid JSON backup or remove the empty/corrupt file to start with a fresh account database.`);
  }
}

function saveAccounts() {
  fs.mkdirSync(path.dirname(ACCOUNT_FILE), { recursive: true, mode: 0o700 });
  const tmp = `${ACCOUNT_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(accounts)), { mode: 0o600 });
  fs.renameSync(tmp, ACCOUNT_FILE);
}

function passwordRecord(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return { salt: salt.toString('base64'), hash: hash.toString('base64') };
}

function passwordMatches(password, record) {
  try {
    const actual = crypto.scryptSync(password, Buffer.from(record.salt, 'base64'), 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    const expected = Buffer.from(record.hash, 'base64');
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}

function sendFile(res, filePath, contentType) {
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Failed to read file', file: path.basename(filePath) }));
      return;
    }

    res.writeHead(200, { 'Content-Type': contentType });
    res.end(data);
  });
}

const requestHandler = (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
  
  if (req.url === '/health') {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({
      status: 'ok', version: '3.0',
      users: users.size, rooms: rooms.size,
      uptime: process.uptime()
    }));
    return;
  }

  if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
    sendFile(res, INDEX_FILE, 'text/html; charset=utf-8');
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
};
const server = tlsOptions ? https.createServer(tlsOptions, requestHandler) : http.createServer(requestHandler);

const io = new Server(server, {
  cors: { origin: '*', methods: ['GET','POST'] },
  pingTimeout: 15000,
  pingInterval: 8000,
  maxHttpBufferSize: 10e6, // 10MB for voice/file chunks
  transports: ['websocket', 'polling']
});

// ── IN-MEMORY STORE (zero persistence) ──
const users     = new Map(); // username -> { socketId, name, status, publicKey, peerId, joinTime }
const sessions  = new Map(); // socketId -> { username }
const tokenOwners = new Map(); // opaque resume token -> username
const accountTokens = new Map(); // one active session token per account
const contacts  = new Map(); // username -> Set<username>
const msgBuffer = new Map(); // convoKey -> [msg] (max 200, wiped on logout)
const deletionNotices = new Map(); // convoKey -> msgId -> pending usernames
const rooms     = new Map(); // roomId -> { host, participants: Set, type, created }
const ratchets  = new Map(); // convoKey -> { rootKey, sendChain, recvChain } (ephemeral)
const callLog   = new Map(); // callId -> { from, to, start, end, type }
const controlSessions = new Map(); // callId -> consented, one-call remote-control session
const controlInputTimes = new Map();

function convoKey(a, b) { return [a, b].sort().join('::'); }

function recordDeletion(key, msgId, usernames) {
  if (!deletionNotices.has(key)) deletionNotices.set(key, new Map());
  const notices = deletionNotices.get(key);
  const pending = notices.get(msgId) || new Set();
  usernames.filter(Boolean).forEach(username => pending.add(username));
  notices.set(msgId, pending);
}

function revokeControlsFor(username) {
  for (const [callId, control] of controlSessions) {
    if (control.owner !== username && control.controller !== username) continue;
    [control.owner, control.controller].forEach(peerName => {
      const peer = users.get(peerName);
      if (peer) io.to(peer.socketId).emit('control:revoked', { callId });
    });
    controlSessions.delete(callId);
    controlInputTimes.delete(callId);
  }
}

function wipeUser(username) {
  revokeControlsFor(username);
  // Wipe messages
  msgBuffer.forEach((_, k) => { if (k.includes(username)) msgBuffer.delete(k); });
  // Wipe ratchet state
  ratchets.forEach((_, k) => { if (k.includes(username)) ratchets.delete(k); });
  // Remove from rooms
  rooms.forEach((room, id) => {
    const wasParticipant = room.participants.delete(username);
    room.members?.delete(username);
    const targets = [...room.participants].map(u => users.get(u)?.socketId).filter(Boolean);
    if (room.host === username) {
      if (targets.length) io.to(targets).emit('room:ended', { roomId: id, reason: 'Host left the call' });
      rooms.delete(id);
    } else {
      if (wasParticipant && targets.length) io.to(targets).emit('room:peer-left', { username });
      if (room.participants.size === 0 || room.members?.size <= 1) rooms.delete(id);
    }
  });
  users.delete(username);
  console.log(`[WIPE] ${username} — all ephemeral data destroyed`);
}

function broadcast(event, data, exclude = null) {
  users.forEach((info, username) => {
    if (username !== exclude) io.to(info.socketId).emit(event, data);
  });
}

function getUserList() {
  const list = [];
  users.forEach((info, username) => {
    list.push({ username, name: info.name, status: info.status, publicKey: info.publicKey });
  });
  return list;
}

function issueSessionToken(username) {
  const oldToken = accountTokens.get(username);
  if (oldToken) tokenOwners.delete(oldToken);
  const token = crypto.randomBytes(32).toString('base64url');
  accountTokens.set(username, token);
  tokenOwners.set(token, username);
  return token;
}

function attachAuthenticatedSocket(socket, username, publicKey, token) {
  const account = accounts.get(username);
  if (!account) { socket.emit('auth:err', { msg: 'Account no longer exists. Register again.' }); return; }
  const old = users.get(username);
  if (old && old.socketId !== socket.id) {
    const oldSocket = io.sockets.sockets.get(old.socketId);
    sessions.delete(old.socketId);
    if (oldSocket) {
      oldSocket.emit('auth:kicked', { reason: 'Signed in from another device' });
      oldSocket.disconnect(true);
    }
  }
  users.set(username, {
    socketId: socket.id,
    name: account.name,
    status: 'online',
    publicKey: publicKey || null,
    joinTime: Date.now()
  });
  sessions.set(socket.id, { username });
  socket.join('global');
  socket.emit('auth:ok', { username, name: account.name, sessionToken: token, serverTime: Date.now() });
  io.emit('users:list', getUserList());
  console.log(`[AUTH] ${username} (${account.name}) joined`);
}

const authLimits = new Map();
function checkAuthRate(socket) {
  const key = socket.handshake.address || 'unknown';
  const now = Date.now();
  const state = authLimits.get(key) || { count: 0, reset: now + 60000 };
  if (now >= state.reset) { state.count = 0; state.reset = now + 60000; }
  state.count++;
  authLimits.set(key, state);
  return state.count <= 12;
}

function isSecureAuthTransport(socket) {
  const address = String(socket.handshake.address || '').toLowerCase();
  const loopback = address === '::1' || address === '127.0.0.1' || address.startsWith('::ffff:127.') || address === '::ffff:7f00:1';
  const connection = socket.request?.connection || socket.request?.socket;
  return loopback || Boolean(connection?.encrypted);
}

// ── RATE LIMITING ──
const rateLimits = new Map(); // socketId -> { count, reset }
function checkRate(socketId, limit = 60) {
  const now = Date.now();
  const r = rateLimits.get(socketId) || { count: 0, reset: now + 60000 };
  if (now > r.reset) { r.count = 0; r.reset = now + 60000; }
  r.count++;
  rateLimits.set(socketId, r);
  return r.count <= limit;
}

io.on('connection', (socket) => {
  console.log(`[CONNECT] ${socket.id} from ${socket.handshake.address}`);

  // Passwords are verified with scrypt; only salted hashes are stored.
  socket.on('auth:register', ({ username, name, password, publicKey } = {}) => {
    if (!isSecureAuthTransport(socket)) { socket.emit('auth:err', { msg: 'Use HTTPS to create an account from another device.' }); return; }
    if (!checkAuthRate(socket)) { socket.emit('auth:err', { msg: 'Too many sign-in attempts. Wait one minute and try again.' }); return; }
    username = String(username || '').trim().toLowerCase();
    name = String(name || '').trim();
    password = String(password || '');
    if (!/^[a-z0-9_]{2,20}$/.test(username)) { socket.emit('auth:err', { msg: 'Username must be 2–20 lowercase letters, numbers, or underscores.' }); return; }
    if (name.length < 1 || name.length > 50) { socket.emit('auth:err', { msg: 'Display name must be 1–50 characters.' }); return; }
    if (password.length < 10 || password.length > 1024) { socket.emit('auth:err', { msg: 'Password must be at least 10 characters.' }); return; }
    if (accounts.has(username)) { socket.emit('auth:err', { msg: 'That username is already registered.' }); return; }
    accounts.set(username, { name, ...passwordRecord(password) });
    try { saveAccounts(); } catch (error) { accounts.delete(username); socket.emit('auth:err', { msg: 'Could not save account. Check server folder permissions.' }); console.error('[AUTH:REGISTER]', error); return; }
    attachAuthenticatedSocket(socket, username, publicKey, issueSessionToken(username));
  });

  socket.on('auth:login', ({ username, password, publicKey } = {}) => {
    if (!isSecureAuthTransport(socket)) { socket.emit('auth:err', { msg: 'Use HTTPS to sign in from another device.' }); return; }
    if (!checkAuthRate(socket)) { socket.emit('auth:err', { msg: 'Too many sign-in attempts. Wait one minute and try again.' }); return; }
    username = String(username || '').trim().toLowerCase();
    password = String(password || '');
    if (!/^[a-z0-9_]{2,20}$/.test(username) || password.length > 1024) { socket.emit('auth:err', { msg: 'Invalid username or password.' }); return; }
    const account = accounts.get(username);
    if (!account || !passwordMatches(password, account)) { socket.emit('auth:err', { msg: 'Invalid username or password.' }); return; }
    attachAuthenticatedSocket(socket, username, publicKey, issueSessionToken(username));
  });

  socket.on('auth:resume', ({ token, publicKey } = {}) => {
    if (!isSecureAuthTransport(socket)) { socket.emit('auth:err', { msg: 'Use HTTPS to resume your session from another device.' }); return; }
    if (!checkAuthRate(socket)) { socket.emit('auth:err', { msg: 'Too many sign-in attempts. Wait one minute and try again.' }); return; }
    const username = tokenOwners.get(token);
    if (!username || !accounts.has(username) || accountTokens.get(username) !== token) {
      socket.emit('auth:err', { msg: 'Session expired. Sign in again.' });
      return;
    }
    attachAuthenticatedSocket(socket, username, publicKey, token);
  });

  // ── KEY EXCHANGE (ECDH for E2E encryption) ──
  socket.on('key:exchange', ({ to, publicKey }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) {
      io.to(target.socketId).emit('key:exchange', {
        from: s.username,
        fromName: users.get(s.username)?.name,
        publicKey
      });
    }
  });

  // Ratchet initialization
  socket.on('ratchet:init', ({ to, initialKey }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) {
      io.to(target.socketId).emit('ratchet:init', { from: s.username, initialKey });
    }
  });

  // ── CONTACTS ──
  socket.on('contacts:get', () => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const myContacts = contacts.get(s.username) || new Set();
    const list = [];
    myContacts.forEach(u => {
      const info = users.get(u);
      list.push({ username: u, name: info?.name || u, status: info?.status || 'offline', publicKey: info?.publicKey });
    });
    socket.emit('contacts:list', list);
  });

  socket.on('contacts:add', ({ target }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    if (!users.has(target)) { socket.emit('contacts:err', { msg: 'User not online' }); return; }
    if (!contacts.has(s.username)) contacts.set(s.username, new Set());
    if (!contacts.has(target)) contacts.set(target, new Set());
    contacts.get(s.username).add(target);
    contacts.get(target).add(s.username);
    const targetInfo = users.get(target);
    const myInfo = users.get(s.username);
    socket.emit('contacts:added', { username: target, name: targetInfo?.name, publicKey: targetInfo?.publicKey });
    io.to(targetInfo.socketId).emit('contacts:added', { username: s.username, name: myInfo?.name, publicKey: myInfo?.publicKey });
  });

  // ── MESSAGING ──
  socket.on('msg:send', ({ to, encrypted, iv, type, fileName, fileSize, fileSizeBytes, fileMime, fileData, duration, totalChunks, msgId, selfDestruct, replyTo } = {}, acknowledge = () => {}) => {
    if (!checkRate(socket.id, 120)) { socket.emit('msg:err', { msg: 'Rate limited' }); acknowledge({ ok: false, error: 'Rate limited' }); return; }
    const s = sessions.get(socket.id);
    if (!s) { acknowledge({ ok: false, error: 'Not authenticated' }); return; }
    if (type === 'file' && (typeof fileName !== 'string' || !fileName.length || fileName.length > 255 || !Number.isSafeInteger(fileSizeBytes) || fileSizeBytes < 0 || !Number.isSafeInteger(totalChunks) || totalChunks < 1 || totalChunks > 100000)) {
      acknowledge({ ok: false, error: 'Invalid file metadata.' }); return;
    }
    const targetUser = users.get(to);
    if (type === 'file' && !targetUser) { acknowledge({ ok: false, delivered: false, error: 'Recipient is offline' }); return; }
    const key = convoKey(s.username, to);
    if (!msgBuffer.has(key)) msgBuffer.set(key, []);

    const msg = {
      id: msgId || crypto.randomUUID(),
      from: s.username,
      to,
      encrypted,       // AES-256-GCM encrypted ciphertext
      iv,              // Initialization vector
      type: type || 'text',
      fileName, fileSize, fileSizeBytes, fileMime, fileData, duration, totalChunks,
      time: Date.now(),
      selfDestruct: selfDestruct || null, // ms until delete
      replyTo: replyTo || null,
      delivered: false,
      read: false
    };

    // Store (only if not self-destructing immediately)
    msgBuffer.get(key).push(msg);
    if (msgBuffer.get(key).length > 200) msgBuffer.get(key).shift();

    // If self-destruct, schedule wipe
    if (selfDestruct && selfDestruct > 0) {
      setTimeout(() => {
        const msgs = msgBuffer.get(key);
        if (msgs) {
          const idx = msgs.findIndex(m => m.id === msg.id);
          if (idx > -1) msgs.splice(idx, 1);
        }
        recordDeletion(key, msg.id, [s.username, to]);
        const targetU = users.get(to);
        if (targetU) io.to(targetU.socketId).emit('msg:deleted', { msgId: msg.id, by: 'selfdestruct' });
        socket.emit('msg:deleted', { msgId: msg.id, by: 'selfdestruct' });
      }, selfDestruct);
    }

    // Relay to recipient
    if (targetUser) {
      io.to(targetUser.socketId).emit('msg:receive', msg);
      msg.delivered = true;
      socket.emit('msg:ack', { msgId: msg.id, delivered: true, time: Date.now() });
      acknowledge({ ok: true, delivered: true });
    } else {
      socket.emit('msg:ack', { msgId: msg.id, delivered: false });
      acknowledge({ ok: true, delivered: false });
    }
  });

  socket.on('file:abort', ({ to, msgId, reason } = {}) => {
    const s = sessions.get(socket.id);
    if (!s || !to || !msgId) return;
    const key = convoKey(s.username, to);
    const msgs = msgBuffer.get(key);
    if (msgs) {
      const index = msgs.findIndex(m => m.id === msgId && m.from === s.username && m.type === 'file');
      if (index !== -1) msgs.splice(index, 1);
    }
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('file:failed', { msgId, from: s.username, reason: String(reason || 'Transfer failed').slice(0, 120) });
  });

  // File chunk relay; acknowledge the sender so the browser can apply backpressure.
  socket.on('file:chunk', ({ to, chunk, iv, encrypted, chunkIndex, totalChunks, msgId, fileName, fileMime, fileSizeBytes }, acknowledge = () => {}) => {
    const s = sessions.get(socket.id);
    if (!s) { acknowledge({ ok: false, error: 'Not authenticated' }); return; }
    if (!checkRate(socket.id, 10000)) { acknowledge({ ok: false, error: 'Transfer rate limited' }); return; }
    const key = convoKey(s.username, to);
    const record = msgBuffer.get(key)?.find(item => item.id === msgId && item.from === s.username && item.type === 'file');
    const bytes = Buffer.isBuffer(chunk) ? chunk.length
      : chunk instanceof ArrayBuffer ? chunk.byteLength
      : ArrayBuffer.isView(chunk) ? chunk.byteLength : -1;
    if (!record || !Number.isSafeInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= record.totalChunks || totalChunks !== record.totalChunks || bytes < 0 || bytes > 2 * 1024 * 1024 || encrypted !== true || !Array.isArray(iv) || iv.length !== 12) {
      acknowledge({ ok: false, error: 'Invalid file chunk.' }); return;
    }
    const target = users.get(to);
    if (!target) { acknowledge({ ok: false, error: 'Recipient is offline' }); return; }
    io.to(target.socketId).emit('file:chunk', {
      from: s.username, chunk, iv, encrypted: true, chunkIndex, totalChunks, msgId,
      fileName: record.fileName, fileMime: record.fileMime, fileSizeBytes: record.fileSizeBytes
    });
    acknowledge({ ok: true });
  });

  socket.on('msg:history', ({ with: w }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const key = convoKey(s.username, w);
    const deletedIds = [...(deletionNotices.get(key) || new Map())]
      .filter(([, pending]) => pending.has(s.username)).map(([id]) => id);
    socket.emit('msg:history', { with: w, msgs: msgBuffer.get(key) || [], deletedIds });
  });

  socket.on('msg:purged', ({ with: w, msgIds } = {}) => {
    const s = sessions.get(socket.id);
    if (!s || !Array.isArray(msgIds)) return;
    const key = convoKey(s.username, w);
    const notices = deletionNotices.get(key);
    if (!notices) return;
    for (const id of msgIds) {
      const pending = notices.get(id);
      if (!pending) continue;
      pending.delete(s.username);
      if (pending.size === 0) notices.delete(id);
    }
    if (notices.size === 0) deletionNotices.delete(key);
  });

  socket.on('msg:read', ({ msgId, from }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const sender = users.get(from);
    if (sender) io.to(sender.socketId).emit('msg:read', { msgId, by: s.username });
  });

  socket.on('msg:delete', ({ msgId, to }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const key = convoKey(s.username, to);
    const msgs = msgBuffer.get(key);
    let removed = false;
    if (msgs) {
      const idx = msgs.findIndex(m => m.id === msgId && m.from === s.username);
      if (idx > -1) { msgs.splice(idx, 1); removed = true; }
    }
    if (!removed) return;
    recordDeletion(key, msgId, [s.username, to]);
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('msg:deleted', { msgId, by: s.username });
    socket.emit('msg:deleted', { msgId, by: s.username });
  });

  socket.on('msg:edit', ({ msgId, to, newEncrypted, newIv }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const key = convoKey(s.username, to);
    const msgs = msgBuffer.get(key);
    if (msgs) {
      const msg = msgs.find(m => m.id === msgId && m.from === s.username);
      if (msg) { msg.encrypted = newEncrypted; msg.iv = newIv; msg.edited = Date.now(); }
    }
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('msg:edited', { msgId, newEncrypted, newIv, editedAt: Date.now() });
  });

  socket.on('msg:typing', ({ to, isTyping }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('msg:typing', { from: s.username, isTyping });
  });

  socket.on('msg:reaction', ({ to, msgId, emoji }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('msg:reaction', { from: s.username, msgId, emoji });
    socket.emit('msg:reaction', { from: s.username, msgId, emoji });
  });

  // ── WEBRTC SIGNALING ──
  socket.on('control:open', ({ callId } = {}) => {
    const s = sessions.get(socket.id);
    const call = callLog.get(callId);
    if (!s || !call || call.end || call.screenOwner !== s.username || ![call.from, call.to].includes(s.username)) return;
    const controller = call.from === s.username ? call.to : call.from;
    const code = String(crypto.randomInt(0, 100000000)).padStart(8, '0');
    controlSessions.set(callId, {
      callId, owner: s.username, controller, codeHash: crypto.createHash('sha256').update(code).digest(),
      status: 'code', attempts: 0, codeExpiresAt: Date.now() + 5 * 60 * 1000, expiresAt: 0, agentToken: null
    });
    socket.emit('control:code', { callId, code, expiresAt: Date.now() + 5 * 60 * 1000 });
  });

  socket.on('control:request', ({ callId, code } = {}) => {
    const s = sessions.get(socket.id);
    const control = controlSessions.get(callId);
    const call = callLog.get(callId);
    if (!s || !control || !call?.start || control.controller !== s.username || control.codeExpiresAt < Date.now() || control.status !== 'code') {
      socket.emit('control:denied', { callId, reason: 'That access code has expired or is unavailable.' }); return;
    }
    const supplied = crypto.createHash('sha256').update(String(code || '').slice(0, 32)).digest();
    control.attempts++;
    if (!crypto.timingSafeEqual(supplied, control.codeHash)) {
      if (control.attempts >= 5) controlSessions.delete(callId);
      socket.emit('control:denied', { callId, reason: 'Incorrect code.' }); return;
    }
    control.status = 'approval';
    const owner = users.get(control.owner);
    if (!owner) { controlSessions.delete(callId); socket.emit('control:denied', { callId, reason: 'Screen owner disconnected.' }); return; }
    io.to(owner.socketId).emit('control:request', { callId, from: s.username, fromName: users.get(s.username)?.name });
    socket.emit('control:waiting', { callId });
  });

  socket.on('control:decision', ({ callId, allow } = {}) => {
    const s = sessions.get(socket.id);
    const control = controlSessions.get(callId);
    if (!s || !control || control.owner !== s.username || control.status !== 'approval') return;
    const controller = users.get(control.controller);
    if (!allow || !controller) {
      controlSessions.delete(callId);
      if (controller) io.to(controller.socketId).emit('control:denied', { callId, reason: 'The screen owner declined control.' });
      return;
    }
    control.status = 'arming';
    control.agentToken = crypto.randomBytes(32).toString('hex');
    control.expiresAt = Date.now() + 3 * 60 * 60 * 1000;
    socket.emit('control:activate', { callId, token: control.agentToken });
  });

  socket.on('control:ready', ({ callId, ready, reason } = {}) => {
    const s = sessions.get(socket.id);
    const control = controlSessions.get(callId);
    if (!s || !control || control.owner !== s.username || control.status !== 'arming') return;
    const controller = users.get(control.controller);
    if (!ready || !controller) {
      controlSessions.delete(callId);
      socket.emit('control:denied', { callId, reason: reason || 'The local control helper is unavailable.' });
      if (controller) io.to(controller.socketId).emit('control:denied', { callId, reason: 'The screen owner control helper is unavailable.' });
      return;
    }
    control.status = 'active';
    io.to(controller.socketId).emit('control:granted', { callId, ownerName: users.get(control.owner)?.name });
    socket.emit('control:active', { callId });
  });

  socket.on('control:input', ({ callId, input } = {}) => {
    const s = sessions.get(socket.id);
    const control = controlSessions.get(callId);
    if (!s || !control || control.status !== 'active' || control.expiresAt < Date.now() || control.controller !== s.username || !input || typeof input !== 'object') return;
    const now = Date.now();
    const throttle = controlInputTimes.get(callId) || { start: now, count: 0 };
    if (now - throttle.start >= 1000) { throttle.start = now; throttle.count = 0; }
    if (++throttle.count > 90) return;
    controlInputTimes.set(callId, throttle);
    const clean = input.type === 'move' && Number.isFinite(input.x) && Number.isFinite(input.y)
      ? { type: 'move', x: Math.max(0, Math.min(1, input.x)), y: Math.max(0, Math.min(1, input.y)) }
      : input.type === 'button' && ['left','right','middle'].includes(input.button) && ['down','up'].includes(input.action)
        ? { type: 'button', button: input.button, action: input.action }
        : input.type === 'wheel' && Number.isFinite(input.deltaY)
          ? { type: 'wheel', deltaY: Math.max(-1200, Math.min(1200, input.deltaY)) }
          : input.type === 'key' && Number.isInteger(input.vk) && input.vk >= 1 && input.vk <= 255 && ['down','up'].includes(input.action)
            ? { type: 'key', vk: input.vk, action: input.action }
            : null;
    if (!clean) return;
    const owner = users.get(control.owner);
    if (owner) io.to(owner.socketId).emit('control:input', { callId, input: clean });
  });

  socket.on('control:close', ({ callId } = {}) => {
    const s = sessions.get(socket.id);
    const control = controlSessions.get(callId);
    if (!s || !control || ![control.owner, control.controller].includes(s.username)) return;
    controlSessions.delete(callId); controlInputTimes.delete(callId);
    [control.owner, control.controller].forEach(username => {
      const peer = users.get(username);
      if (peer) io.to(peer.socketId).emit('control:revoked', { callId });
    });
  });

  socket.on('screen:state', ({ callId, active, hasVideo } = {}) => {
    const s = sessions.get(socket.id);
    const call = callLog.get(callId);
    if (!s || !call || call.end || ![call.from, call.to].includes(s.username)) return;
    if (call.screenOwner && call.screenOwner !== s.username) return;
    const peerName = call.from === s.username ? call.to : call.from;
    call.screenOwner = active ? s.username : (call.screenOwner === s.username ? null : call.screenOwner);
    const peer = users.get(peerName);
    if (peer) io.to(peer.socketId).emit('screen:state', { callId, active: Boolean(active), hasVideo: active ? true : Boolean(hasVideo) });
    if (!active) {
      const control = controlSessions.get(callId);
      if (control) {
        [control.owner, control.controller].forEach(username => {
          const target = users.get(username);
          if (target) io.to(target.socketId).emit('control:revoked', { callId });
        });
        controlSessions.delete(callId); controlInputTimes.delete(callId);
      }
    }
  });

  socket.on('call:offer', ({ to, offer, callId, callType, isScreenShare }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (!target) { socket.emit('call:err', { msg: 'User offline' }); return; }
    const id = callId || crypto.randomUUID();
    const previous = callLog.get(id);
    callLog.set(id, { from: s.username, to, type: callType, isScreenShare, screenOwner: isScreenShare ? s.username : previous?.screenOwner || null, start: null, end: null });
    io.to(target.socketId).emit('call:incoming', {
      callId: id, from: s.username,
      fromName: users.get(s.username)?.name,
      callType, offer, isScreenShare: isScreenShare || false
    });
  });

  socket.on('call:answer', ({ callId, answer, to }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('call:answered', { callId, answer, from: s.username });
    const log = callLog.get(callId);
    if (log) log.start = Date.now();
  });

  socket.on('call:ice', ({ to, candidate, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('call:ice', { candidate, from: s.username, callId });
  });

  socket.on('call:decline', ({ callId, to }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('call:declined', { callId, from: s.username });
    callLog.delete(callId);
    const control = controlSessions.get(callId);
    if (control) {
      [control.owner, control.controller].forEach(username => {
        const peer = users.get(username);
        if (peer) io.to(peer.socketId).emit('control:revoked', { callId });
      });
      controlSessions.delete(callId); controlInputTimes.delete(callId);
    }
  });

  socket.on('call:end', ({ to, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('call:ended', { callId, from: s.username });
    const log = callLog.get(callId);
    if (log) { log.end = Date.now(); }
    const control = controlSessions.get(callId);
    if (control) {
      [control.owner, control.controller].forEach(username => {
        const peer = users.get(username);
        if (peer) io.to(peer.socketId).emit('control:revoked', { callId });
      });
      controlSessions.delete(callId); controlInputTimes.delete(callId);
    }
    // Don't persist call log — wipe after 5min
    setTimeout(() => callLog.delete(callId), 300000);
  });

  socket.on('call:reaction', ({ to, emoji, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('call:reaction', { from: s.username, emoji, callId });
  });

  // Adaptive bitrate hint
  socket.on('call:quality', ({ to, quality, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('call:quality', { from: s.username, quality, callId });
  });

  // ── GROUP / ROOMS ──
  socket.on('room:create', ({ participants, callType, callId } = {}) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    if (!Array.isArray(participants)) { socket.emit('room:err', { msg: 'Choose at least one participant.' }); return; }
    participants = [...new Set(participants.filter(u => typeof u === 'string' && u !== s.username))];
    if (!participants.length || participants.length > 5) { socket.emit('room:err', { msg: 'Group calls support 2–6 people.' }); return; }
    const allowedContacts = contacts.get(s.username) || new Set();
    if (participants.some(u => !allowedContacts.has(u))) { socket.emit('room:err', { msg: 'Group calls can only invite your contacts.' }); return; }
    const missing = participants.filter(u => !users.has(u));
    if (missing.length) { socket.emit('room:err', { msg: `${missing.join(', ')} is offline.` }); return; }
    const roomId = callId || crypto.randomUUID();
    const members = new Set([s.username, ...participants]);
    rooms.set(roomId, { host: s.username, members, participants: new Set([s.username]), type: callType || 'video', created: Date.now() });
    participants.forEach(p => {
      const pu = users.get(p);
      io.to(pu.socketId).emit('room:invite', { roomId, from: s.username, fromName: users.get(s.username)?.name, callType: callType || 'video', participants: [...members] });
    });
    socket.emit('room:created', { roomId });
  });

  socket.on('room:join', ({ roomId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const room = rooms.get(roomId);
    if (!room) { socket.emit('room:err', { msg: 'Room not found' }); return; }
    if (!room.members.has(s.username)) { socket.emit('room:err', { msg: 'You were not invited to this call.' }); return; }
    if (!room.participants.has(s.username) && room.participants.size >= 6) { socket.emit('room:err', { msg: 'This call is full.' }); return; }
    room.participants.add(s.username);
    socket.join('room:' + roomId);
    socket.to('room:' + roomId).emit('room:peer-joined', { username: s.username, name: users.get(s.username)?.name });
    socket.emit('room:ok', { roomId, participants: [...room.participants] });
  });

  socket.on('room:decline', ({ roomId } = {}) => {
    const s = sessions.get(socket.id);
    const room = rooms.get(roomId);
    if (!s || !room || !room.members.has(s.username) || s.username === room.host) return;
    room.members.delete(s.username);
    const host = users.get(room.host);
    if (host) io.to(host.socketId).emit('room:invite-declined', { roomId, username: s.username });
    if (room.members.size <= 1) rooms.delete(roomId);
  });

  socket.on('room:leave', ({ roomId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const room = rooms.get(roomId);
    if (room) {
      room.participants.delete(s.username);
      room.members.delete(s.username);
      socket.leave('room:' + roomId);
      io.to('room:' + roomId).emit('room:peer-left', { username: s.username });
      if (s.username === room.host) {
        socket.to('room:' + roomId).emit('room:ended', { roomId, reason: 'Host ended the call' });
        rooms.delete(roomId);
      } else if (room.participants.size === 0) rooms.delete(roomId);
    }
  });

  // Mesh signaling for group calls
  socket.on('room:offer', ({ roomId, to, offer, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const room = rooms.get(roomId);
    if (!room?.participants.has(s.username) || !room.participants.has(to)) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('room:offer', { from: s.username, offer, roomId, callId });
  });

  socket.on('room:answer', ({ roomId, to, answer, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const room = rooms.get(roomId);
    if (!room?.participants.has(s.username) || !room.participants.has(to)) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('room:answer', { from: s.username, answer, roomId, callId });
  });

  socket.on('room:ice', ({ roomId, to, candidate, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const room = rooms.get(roomId);
    if (!room?.participants.has(s.username) || !room.participants.has(to)) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('room:ice', { from: s.username, candidate, roomId, callId });
  });

  // ── STATUS ──
  socket.on('status:set', ({ status }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const u = users.get(s.username);
    if (u) { u.status = ['online','away','dnd','invisible'].includes(status) ? status : 'online'; io.emit('users:list', getUserList()); }
  });

  // ── LOGOUT / DISCONNECT ──
  socket.on('auth:logout', () => {
    const s = sessions.get(socket.id);
    if (s) {
      const token = accountTokens.get(s.username);
      if (token) tokenOwners.delete(token);
      accountTokens.delete(s.username);
      wipeUser(s.username);
      sessions.delete(socket.id);
      io.emit('users:list', getUserList());
    }
    socket.emit('auth:loggedout');
    socket.disconnect(true);
  });

  socket.on('disconnect', (reason) => {
    const s = sessions.get(socket.id);
    if (s) {
      revokeControlsFor(s.username);
      const u = users.get(s.username);
      if (u) {
        u.status = 'offline';
        io.emit('users:list', getUserList());
      }
      // Auto-wipe after 60s if not reconnected
      setTimeout(() => {
        const stillHere = users.get(s.username);
        if (stillHere?.socketId === socket.id && stillHere.status === 'offline') {
          wipeUser(s.username);
          io.emit('users:list', getUserList());
        }
      }, 60000);
    }
    sessions.delete(socket.id);
    console.log(`[DISCONNECT] ${socket.id} — ${reason}`);
  });
});

// Cleanup stale rooms every 5 min
setInterval(() => {
  const now = Date.now();
  rooms.forEach((room, id) => {
    if (now - room.created > 3600000) rooms.delete(id); // 1hr max
  });
}, 300000);

function startServer(port = DEFAULT_PORT) {
  server.once('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      const nextPort = port + 1;
      console.warn(`[WARN] Port ${port} is in use, retrying on ${nextPort}`);
      startServer(nextPort);
      return;
    }

    console.error('[FATAL] Failed to start server:', err);
    process.exit(1);
  });

  server.listen(port, HOST, () => {
    server.removeAllListeners('error');
    console.log('\nNexTalk Secure Signaling Server v3.0');
    const scheme = tlsOptions ? 'https' : 'http';
    console.log(`   URL: ${scheme}://localhost:${port}`);
    console.log(`   Health: ${scheme}://localhost:${port}/health`);
    if (!tlsOptions) console.warn('   HTTPS is not configured. Phone media access on LAN requires TLS_KEY_PATH and TLS_CERT_PATH.');
    console.log('   Zero-persistence mode: ON');
    console.log('   E2E encryption: ECDH + AES-256-GCM');
    console.log('   Auto-wipe on logout: ON\n');
  });
}

const PORT = DEFAULT_PORT;
startServer(PORT);
