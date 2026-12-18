// Minimal VLESS over WebSocket node. No dependencies (Node built-ins only).
// Env: UUID (required, same on every service), PORT (default 8080).
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const tls = require('tls');

const UUID = (process.env.UUID || '').toLowerCase();
const PORT = process.env.PORT || 8080;

// Public domains of the two services. Updated after Railway generates them.
const PEERS = [
  { host: 'node-us-production-645b9e71.up.railway.app', name: '美国加利福尼亚机房' },
  { host: 'node-sg-production-b3b9803e.up.railway.app', name: '新加坡机房' },
  { host: 'node-eu-production-c68b5e44.up.railway.app', name: '荷兰阿姆斯特丹机房' },
  { host: 'node-useast-production.up.railway.app', name: '美国弗吉尼亚机房' },
];

function subscription() {
  const links = PEERS.map(({ host, name }) =>
    `vless://${UUID}@${host}:443?encryption=none&security=tls&sni=${host}` +
    `&fp=chrome&type=ws&host=${host}&path=%2Fws#${encodeURIComponent(name)}`);
  const gate = PEERS[1].host;
  const relays = [
    { path: '/r-us', name: '中转-美国加利福尼亚' },
    { path: '/r-eu', name: '中转-荷兰阿姆斯特丹' },
    { path: '/r-useast', name: '中转-美国弗吉尼亚' },
  ].map(({ path, name }) =>
    `vless://${UUID}@${gate}:443?encryption=none&security=tls&sni=${gate}` +
    `&fp=chrome&type=ws&host=${gate}&path=${encodeURIComponent(path)}#${encodeURIComponent(name)}`);
  return Buffer.from(links.concat(relays).join('\n')).toString('base64');
}

const server = http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (path === '/') { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('ok'); }
  else if (path === '/sub') {
    if (!UUID) { res.writeHead(500); res.end('UUID not set'); return; }
    res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end(subscription());
  } else { res.writeHead(404); res.end('not found'); }
});

// --- WebSocket (RFC 6455) minimal server ---
function acceptKey(key) {
  return crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function sendFrame(socket, opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.from([0x80 | opcode, len]); }
  else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  socket.write(Buffer.concat([head, payload]));
}

server.on('upgrade', (req, socket) => {
  const path = (req.url || '').split('?')[0];
  const key = req.headers['sec-websocket-key'];
  const relayTargets = { '/r-us': PEERS[0].host, '/r-sg': PEERS[1].host, '/r-eu': PEERS[2].host, '/r-useast': PEERS[3].host };
  if (relayTargets[path] && key) {
    const target = relayTargets[path];
    const up = tls.connect(443, target, { servername: target }, () => {
      up.write('GET /ws HTTP/1.1\r\nHost: ' + target + '\r\nUpgrade: websocket\r\n' +
        'Connection: Upgrade\r\nSec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n\r\n');
      socket.pipe(up); up.pipe(socket);
    });
    up.on('error', () => socket.destroy());
    socket.on('error', () => up.destroy());
    return;
  }
  if (path !== '/ws' || !key || !UUID) { socket.destroy(); return; }
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n' +
    `Connection: Upgrade\r\nSec-WebSocket-Accept: ${acceptKey(key)}\r\n\r\n`);
  socket.setNoDelay(true);

  let buf = Buffer.alloc(0);       // unparsed WS bytes
  let frag = null;                 // fragmented message parts
  let tcp = null;                  // outbound connection
  let headerBuf = Buffer.alloc(0); // VLESS header accumulator
  let headerDone = false;
  const pending = [];              // payload waiting for TCP connect

  function closeAll() { try { socket.destroy(); } catch {} if (tcp) tcp.destroy(); }

  function handleMessage(msg) {
    if (headerDone) { if (tcp && tcp.writable) tcp.write(msg); else pending.push(msg); return; }
    headerBuf = Buffer.concat([headerBuf, msg]);
    if (headerBuf.length < 18) return;
    const version = headerBuf[0];
    const id = headerBuf.subarray(1, 17).toString('hex');
    const want = UUID.replace(/-/g, '');
    if (id !== want) return closeAll();
    const addonLen = headerBuf[17];
    let off = 18 + addonLen;
    if (headerBuf.length < off + 4) return;
    const cmd = headerBuf[off];
    const port = headerBuf.readUInt16BE(off + 1);
    const atyp = headerBuf[off + 3];
    off += 4;
    let host;
    if (atyp === 1) { if (headerBuf.length < off + 4) return; host = [...headerBuf.subarray(off, off + 4)].join('.'); off += 4; }
    else if (atyp === 2) {
      if (headerBuf.length < off + 1) return;
      const l = headerBuf[off];
      if (headerBuf.length < off + 1 + l) return;
      host = headerBuf.subarray(off + 1, off + 1 + l).toString();
      off += 1 + l;
    } else if (atyp === 3) {
      if (headerBuf.length < off + 16) return;
      const parts = [];
      for (let i = 0; i < 16; i += 2) parts.push(headerBuf.readUInt16BE(off + i).toString(16));
      host = parts.join(':'); off += 16;
    } else return closeAll();
    if (cmd !== 1) return closeAll(); // TCP only
    headerDone = true;
    const firstPayload = headerBuf.subarray(off);
    tcp = net.connect(port, host, () => {
      sendFrame(socket, 2, Buffer.from([version, 0]));
      if (firstPayload.length) tcp.write(firstPayload);
      for (const p of pending) tcp.write(p);
      pending.length = 0;
    });
    tcp.setNoDelay(true);
    tcp.on('data', (d) => { if (!socket.destroyed) sendFrame(socket, 2, d); });
    tcp.on('error', closeAll);
    tcp.on('close', () => { if (!socket.destroyed) { sendFrame(socket, 8, Buffer.alloc(0)); socket.end(); } });
  }

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      const fin = buf[0] & 0x80, opcode = buf[0] & 0x0f;
      const masked = buf[1] & 0x80;
      let len = buf[1] & 0x7f, off = 2;
      if (len === 126) { if (buf.length < off + 2) return; len = buf.readUInt16BE(off); off += 2; }
      else if (len === 127) { if (buf.length < off + 8) return; len = Number(buf.readBigUInt64BE(off)); off += 8; }
      let mask = null;
      if (masked) { if (buf.length < off + 4) return; mask = buf.subarray(off, off + 4); off += 4; }
      if (buf.length < off + len) return;
      let payload = Buffer.from(buf.subarray(off, off + len));
      buf = buf.subarray(off + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      if (opcode === 8) return closeAll();
      if (opcode === 9) { sendFrame(socket, 10, payload); continue; }
      if (opcode === 10) continue;
      if (opcode === 0) { if (frag) frag.push(payload); if (fin && frag) { handleMessage(Buffer.concat(frag)); frag = null; } continue; }
      if (!fin) { frag = [payload]; continue; }
      handleMessage(payload);
    }
  });
  socket.on('error', closeAll);
  socket.on('close', () => { if (tcp) tcp.destroy(); });
});

server.listen(PORT, () => console.log(`listening on ${PORT}`));
