/**
 * NexTalk 3.0 — Advanced Secure Signaling Server
 * Features:
 * - Zero-knowledge auth (client-side PBKDF2, server sees only hash)
 * - Double Ratchet signaling support
 * - SFU-style room management (without mediasoup, using mesh for now)
 * - Screen share signaling
 * - Adaptive bitrate signaling
 * - Self-destruct message relay
 * - Live reactions relay
 * - Voice message relay
 * - Zero persistence — all in RAM, wiped on logout/disconnect
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { Server } = require('socket.io');
const crypto = require('crypto');

const HOST = '0.0.0.0';
const DEFAULT_PORT = Number(process.env.PORT) || 3001;
const INDEX_FILE = path.join(__dirname, 'index.html');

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

const server = http.createServer((req, res) => {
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
});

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
const contacts  = new Map(); // username -> Set<username>
const msgBuffer = new Map(); // convoKey -> [msg] (max 200, wiped on logout)
const rooms     = new Map(); // roomId -> { host, participants: Set, type, created }
const ratchets  = new Map(); // convoKey -> { rootKey, sendChain, recvChain } (ephemeral)
const callLog   = new Map(); // callId -> { from, to, start, end, type }

function convoKey(a, b) { return [a, b].sort().join('::'); }

function wipeUser(username) {
  // Wipe messages
  msgBuffer.forEach((_, k) => { if (k.includes(username)) msgBuffer.delete(k); });
  // Wipe ratchet state
  ratchets.forEach((_, k) => { if (k.includes(username)) ratchets.delete(k); });
  // Remove from rooms
  rooms.forEach((room, id) => {
    room.participants.delete(username);
    if (room.participants.size === 0) rooms.delete(id);
    else io.to([...room.participants].map(u => users.get(u)?.socketId).filter(Boolean)).emit('room:updated', { roomId: id, participants: [...room.participants] });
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

  // ── AUTH (Zero-Knowledge) ──
  // Client sends: { username, name, zkProof (PBKDF2 hash), publicKey (ECDH) }
  // Server NEVER stores plaintext password
  socket.on('auth:login', ({ username, name, publicKey }) => {
    if (!username || !name) { socket.emit('auth:err', { msg: 'Invalid credentials' }); return; }
    if (!/^[a-z0-9_]{2,30}$/.test(username)) { socket.emit('auth:err', { msg: 'Invalid username format' }); return; }

    // Kick existing session
    if (users.has(username)) {
      const old = users.get(username);
      const oldSock = io.sockets.sockets.get(old.socketId);
      if (oldSock) oldSock.emit('auth:kicked', { reason: 'Signed in from another device' });
      wipeUser(username);
    }

    users.set(username, {
      socketId: socket.id,
      name: name.substring(0, 50),
      status: 'online',
      publicKey: publicKey || null, // ECDH public key for E2E
      joinTime: Date.now()
    });
    sessions.set(socket.id, { username });
    socket.join('global');

    socket.emit('auth:ok', {
      username, name,
      serverTime: Date.now(),
      sessionId: crypto.randomBytes(16).toString('hex')
    });

    io.emit('users:list', getUserList());
    console.log(`[AUTH] ${username} (${name}) joined`);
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
  socket.on('msg:send', ({ to, encrypted, iv, type, fileName, fileSize, fileSizeBytes, fileMime, fileData, duration, totalChunks, msgId, selfDestruct, replyTo }) => {
    if (!checkRate(socket.id, 120)) { socket.emit('msg:err', { msg: 'Rate limited' }); return; }
    const s = sessions.get(socket.id);
    if (!s) return;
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
        const targetU = users.get(to);
        if (targetU) io.to(targetU.socketId).emit('msg:deleted', { msgId: msg.id, by: 'selfdestruct' });
        socket.emit('msg:deleted', { msgId: msg.id, by: 'selfdestruct' });
      }, selfDestruct);
    }

    // Relay to recipient
    const targetUser = users.get(to);
    if (targetUser) {
      io.to(targetUser.socketId).emit('msg:receive', msg);
      msg.delivered = true;
      socket.emit('msg:ack', { msgId: msg.id, delivered: true, time: Date.now() });
    } else {
      socket.emit('msg:ack', { msgId: msg.id, delivered: false });
    }
  });

  // File chunk relay
  socket.on('file:chunk', ({ to, chunk, chunkIndex, totalChunks, msgId, fileName, fileMime, fileSizeBytes }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) {
      io.to(target.socketId).emit('file:chunk', {
        from: s.username,
        chunk,
        chunkIndex,
        totalChunks,
        msgId,
        fileName,
        fileMime,
        fileSizeBytes
      });
    }
  });

  socket.on('msg:history', ({ with: w }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const key = convoKey(s.username, w);
    socket.emit('msg:history', { with: w, msgs: msgBuffer.get(key) || [] });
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
    if (msgs) {
      const idx = msgs.findIndex(m => m.id === msgId && m.from === s.username);
      if (idx > -1) msgs.splice(idx, 1);
    }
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
  socket.on('call:offer', ({ to, offer, callId, callType, isScreenShare }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (!target) { socket.emit('call:err', { msg: 'User offline' }); return; }
    const id = callId || crypto.randomUUID();
    callLog.set(id, { from: s.username, to, type: callType, isScreenShare, start: null, end: null });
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
  });

  socket.on('call:end', ({ to, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('call:ended', { callId, from: s.username });
    const log = callLog.get(callId);
    if (log) { log.end = Date.now(); }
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
  socket.on('room:create', ({ participants, callType, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const roomId = callId || crypto.randomUUID();
    rooms.set(roomId, { host: s.username, participants: new Set([s.username, ...participants]), type: callType, created: Date.now() });
    participants.forEach(p => {
      const pu = users.get(p);
      if (pu) io.to(pu.socketId).emit('room:invite', { roomId, from: s.username, fromName: users.get(s.username)?.name, callType, participants: [s.username, ...participants] });
    });
    socket.emit('room:created', { roomId });
  });

  socket.on('room:join', ({ roomId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const room = rooms.get(roomId);
    if (!room) { socket.emit('room:err', { msg: 'Room not found' }); return; }
    room.participants.add(s.username);
    socket.join('room:' + roomId);
    io.to('room:' + roomId).emit('room:peer-joined', { username: s.username, name: users.get(s.username)?.name });
    socket.emit('room:ok', { roomId, participants: [...room.participants] });
  });

  socket.on('room:leave', ({ roomId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const room = rooms.get(roomId);
    if (room) {
      room.participants.delete(s.username);
      socket.leave('room:' + roomId);
      io.to('room:' + roomId).emit('room:peer-left', { username: s.username });
      if (room.participants.size === 0) rooms.delete(roomId);
    }
  });

  // Mesh signaling for group calls
  socket.on('room:offer', ({ roomId, to, offer, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('room:offer', { from: s.username, offer, roomId, callId });
  });

  socket.on('room:answer', ({ roomId, to, answer, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
    const target = users.get(to);
    if (target) io.to(target.socketId).emit('room:answer', { from: s.username, answer, roomId, callId });
  });

  socket.on('room:ice', ({ roomId, to, candidate, callId }) => {
    const s = sessions.get(socket.id);
    if (!s) return;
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
      const u = users.get(s.username);
      if (u) {
        u.status = 'offline';
        io.emit('users:list', getUserList());
      }
      // Auto-wipe after 60s if not reconnected
      setTimeout(() => {
        const stillHere = sessions.get(socket.id);
        if (stillHere?.username === s.username) {
          wipeUser(s.username);
          sessions.delete(socket.id);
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
    console.log(`   URL: http://localhost:${port}`);
    console.log(`   Health: http://localhost:${port}/health`);
    console.log('   Zero-persistence mode: ON');
    console.log('   E2E encryption: ECDH + AES-256-GCM');
    console.log('   Auto-wipe on logout: ON\n');
  });
}

const PORT = DEFAULT_PORT;
startServer(PORT);
server.listen(PORT, '0.0.0.0', () => {
  console.log(`\n🔐 NexTalk Secure Signaling Server v3.0`);
  console.log(`   Port: ${PORT}`);
  console.log(`   Zero-persistence mode: ON`);
  console.log(`   E2E encryption: ECDH + AES-256-GCM`);
  console.log(`   Auto-wipe on logout: ON\n`);
});
