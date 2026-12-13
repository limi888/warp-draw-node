// WARP draw station + VLESS node, for a single container (e.g. Railway Singapore).
//
// What it does:
//   - Repeatedly registers a fresh free Cloudflare WARP account (wgcf),
//     brings it up in userspace (wireproxy, no TUN/root needed), checks the
//     exit IP's label in Cloudflare's warp-egress geofeed, and keeps drawing
//     until a rare-country exit (default list includes CN) is hit.
//   - On a hit it stops drawing, keeps that tunnel up, prints the winning
//     account config to the log (container filesystems are ephemeral), and
//     serves a VLESS-over-WebSocket node whose outbound goes through the
//     winning WARP tunnel.
//   - GET /        -> "ok"
//   - GET /sub     -> base64 subscription with one node (token-gated if set)
//   - GET /status  -> JSON draw state (token required)
//
// Env vars:
//   PORT              listen port (platform-injected; default 8080)
//   UUID              VLESS user UUID (required; keep secret)
//   SUB_TOKEN         token for /sub and /status (required for /status)
//   REMARK            node remark in subscription (default 新加坡机房)
//   DRAW_INTERVAL_MS  pause between draws (default 8000)
//   RARE              comma-separated country codes that count as a hit
//   AUTO_REDRAW       "1" to resume drawing if a hit exit drifts away
const http = require('http');
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFile } = require('child_process');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8080;
const UUID = (process.env.UUID || '').trim();
const SUB_TOKEN = (process.env.SUB_TOKEN || '').trim();
const REMARK = process.env.REMARK || '新加坡机房';
const DRAW_INTERVAL_MS = parseInt(process.env.DRAW_INTERVAL_MS || '8000', 10);
const AUTO_REDRAW = process.env.AUTO_REDRAW === '1';
const RARE = new Set(
  (process.env.RARE ||
    'CN,EH,IO,MS,PF,ST,GG,PM,GP,NF,VI,VG,WF,BQ,SX,GL,CX,TF,IM,FK,PW,MP,AQ,SJ,HM,BV,VC,FJ,FO,NU,TC')
    .split(',')
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean)
);
const SOCKS_HOST = '127.0.0.1';
const SOCKS_PORT = 40000;
const GEO_URL = 'https://api.cloudflare.com/warp-egress-ip-ranges.csv';

const state = {
  startedAt: new Date().toISOString(),
  phase: 'starting', // starting | drawing | hit | backoff
  draws: 0,
  lastResults: [], // {time, exitIp, cc, city, traceLoc}
  currentExit: null,
  hit: null, // {time, exitIp, cc, city, accountToml, profileConf}
  lastError: null,
  geoEntries: 0,
};

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- geofeed label lookup ----------
let geoExact = new Map(); // "104.28.20.1" -> {cc, city}
let geoPrefix24 = new Map(); // "104.28.20" -> {cc, city}

function parseGeoCsv(text) {
  const exact = new Map();
  const p24 = new Map();
  for (const line of text.split('\n')) {
    const parts = line.trim().split(',');
    if (parts.length < 2) continue;
    const prefix = parts[0].trim();
    const cc = (parts[1] || '').trim().toUpperCase();
    const city = (parts[3] || '').trim();
    if (!cc || !prefix.includes('/')) continue;
    const [ip, len] = prefix.split('/');
    if (len === '32') exact.set(ip, { cc, city });
    else if (len === '24') p24.set(ip.split('.').slice(0, 3).join('.'), { cc, city });
    else if (!exact.has(ip)) exact.set(ip, { cc, city });
  }
  return { exact, p24 };
}

function lookupLabel(ip) {
  if (!ip) return null;
  if (geoExact.has(ip)) return geoExact.get(ip);
  const p = ip.split('.').slice(0, 3).join('.');
  if (geoPrefix24.has(p)) return geoPrefix24.get(p);
  return null;
}

function fetchGeo() {
  return new Promise((resolve) => {
    const req = httpsGet(GEO_URL, (err, body) => {
      if (err) {
        log('geo feed fetch failed:', err.message);
        resolve(false);
        return;
      }
      const { exact, p24 } = parseGeoCsv(body);
      geoExact = exact;
      geoPrefix24 = p24;
      state.geoEntries = exact.size + p24.size;
      log(`geo feed loaded: ${exact.size} exact, ${p24.size} /24 entries`);
      resolve(true);
    });
    req.setTimeout(15000, () => req.destroy(new Error('geo timeout')));
  });
}

function httpsGet(url, cb) {
  const https = require('https');
  return https
    .get(url, { headers: { 'User-Agent': 'warp-draw/1.0' } }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => cb(null, body));
    })
    .on('error', (e) => cb(e));
}

// ---------- minimal SOCKS5 client ----------
function socks5Connect(destHost, destPort, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(SOCKS_PORT, SOCKS_HOST);
    let stage = 0;
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error('socks5 timeout'));
    }, timeoutMs);
    const fail = (e) => {
      clearTimeout(timer);
      sock.destroy();
      reject(e);
    };
    sock.on('error', fail);
    sock.on('connect', () => {
      sock.write(Buffer.from([0x05, 0x01, 0x00])); // ver, 1 method, no-auth
    });
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0) {
        if (buf.length < 2) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x00) return fail(new Error('socks5 auth rejected'));
        buf = buf.subarray(2);
        stage = 1;
        // CONNECT request, domain address type (resolved inside tunnel)
        const hostBuf = Buffer.from(destHost, 'utf8');
        const req = Buffer.concat([
          Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
          hostBuf,
          Buffer.from([(destPort >> 8) & 0xff, destPort & 0xff]),
        ]);
        sock.write(req);
      } else if (stage === 1) {
        if (buf.length < 4) return;
        if (buf[1] !== 0x00) return fail(new Error(`socks5 connect failed rep=${buf[1]}`));
        const atyp = buf[3];
        let need = 4;
        if (atyp === 0x01) need += 4 + 2;
        else if (atyp === 0x03) {
          if (buf.length < 5) return;
          need += 1 + buf[4] + 2;
        } else if (atyp === 0x04) need += 16 + 2;
        if (buf.length < need) return;
        const rest = buf.subarray(need);
        clearTimeout(timer);
        sock.removeAllListeners('data');
        sock.removeAllListeners('error');
        if (rest.length) sock.unshift(rest);
        resolve(sock);
      }
    });
  });
}

// ---------- exit check through the tunnel ----------
async function checkExit() {
  // Cloudflare trace over TLS: returns ip=, loc=, warp=
  const raw = await socks5Connect('www.cloudflare.com', 443, 12000);
  const secure = tls.connect({ socket: raw, servername: 'www.cloudflare.com' });
  const body = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('trace timeout')), 12000);
    let data = '';
    secure.on('secureConnect', () => {
      secure.write(
        'GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\n\r\n'
      );
    });
    secure.on('data', (c) => (data += c));
    secure.on('end', () => {
      clearTimeout(timer);
      resolve(data);
    });
    secure.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
  const fields = {};
  for (const line of body.split('\n')) {
    const i = line.indexOf('=');
    if (i > 0) fields[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  if (!fields.ip) throw new Error('trace gave no ip');
  return { exitIp: fields.ip, traceLoc: fields.loc || null, warp: fields.warp || null };
}

// ---------- wgcf + wireproxy management ----------
let wireproxyProc = null;
let currentWorkDir = null;

function run(cmd, args, cwd, timeoutMs = 40000) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { cwd, timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) {
        const firstLine = (stderr || stdout || '').split('\n').find((l) => l.trim()) || '';
        err.message = `${cmd} ${args.join(' ')} failed: ${firstLine.slice(0, 200)}`;
        reject(err);
      } else resolve(stdout);
    });
  });
}

async function registerAccount(workDir) {
  await run('wgcf', ['register', '--accept-tos'], workDir);
  await run('wgcf', ['generate'], workDir);
  const profile = fs.readFileSync(path.join(workDir, 'wgcf-profile.conf'), 'utf8');
  const account = fs.readFileSync(path.join(workDir, 'wgcf-account.toml'), 'utf8');
  return { profile, account };
}

// WARP WireGuard ingress is 162.159.193.0/24, UDP 2408 with fallbacks
// 500/1701/4500. Some hosts filter specific UDP ports, so rotate endpoints
// within one account before giving up on it.
function endpointCandidates() {
  const list = ['engage.cloudflareclient.com:2408'];
  const ports = [2408, 500, 1701, 4500];
  const ips = [];
  for (let i = 1; i <= 10; i++) ips.push(`162.159.193.${i}`);
  // shuffle IPs, then pair each port round with a different IP
  for (let i = ips.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [ips[i], ips[j]] = [ips[j], ips[i]];
  }
  ports.forEach((port, idx) => {
    list.push(`${ips[idx % ips.length]}:${port}`);
    list.push(`${ips[(idx + 4) % ips.length]}:${port}`);
  });
  return list;
}

function toWireproxyConfig(profile, endpoint) {
  let conf = profile.trim() + '\n';
  if (endpoint) {
    conf = conf.replace(/^Endpoint\s*=.*$/m, `Endpoint = ${endpoint}`);
  }
  if (!/PersistentKeepalive/i.test(conf)) {
    conf = conf.replace(/(\[Peer\][\s\S]*?)(\n\[|$)/, (m, peer, tail) =>
      peer.trimEnd() + '\nPersistentKeepalive = 25\n' + (tail === '\n[' ? '\n[' : '')
    );
  }
  conf += `\n[Socks5]\nBindAddress = ${SOCKS_HOST}:${SOCKS_PORT}\n`;
  return conf;
}

function startWireproxy(workDir, profile, endpoint) {
  const confPath = path.join(workDir, 'wireproxy.conf');
  fs.writeFileSync(confPath, toWireproxyConfig(profile, endpoint));
  const proc = spawn('wireproxy', ['-c', confPath], { stdio: ['ignore', 'pipe', 'pipe'] });
  proc.stdout.on('data', (d) => process.stdout.write(`[wireproxy] ${d}`));
  proc.stderr.on('data', (d) => process.stderr.write(`[wireproxy] ${d}`));
  wireproxyProc = proc;
  return proc;
}

function stopWireproxy() {
  if (wireproxyProc && !wireproxyProc.killed) {
    wireproxyProc.kill('SIGTERM');
  }
  wireproxyProc = null;
}

async function waitForExit(deadlineMs = 30000) {
  const start = Date.now();
  let lastErr = null;
  while (Date.now() - start < deadlineMs) {
    try {
      return await checkExit();
    } catch (e) {
      lastErr = e;
      await sleep(2000);
    }
  }
  throw lastErr || new Error('exit check failed');
}

// ---------- draw loop ----------
async function drawOnce() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'draw-'));
  currentWorkDir = workDir;
  try {
    const { profile, account } = await registerAccount(workDir);
    // Try endpoints within this account; registration is the rate-limited
    // step, endpoint rotation is cheap.
    let exitInfo = null;
    let usedEndpoint = null;
    let lastErr = null;
    for (const endpoint of endpointCandidates()) {
      startWireproxy(workDir, profile, endpoint);
      try {
        exitInfo = await waitForExit(12000);
        usedEndpoint = endpoint;
        break;
      } catch (e) {
        lastErr = e;
        log(`endpoint ${endpoint} failed: ${e.message}`);
        stopWireproxy();
        await sleep(500);
      }
    }
    if (!exitInfo) {
      throw new Error(`all endpoints failed (last: ${lastErr && lastErr.message})`);
    }
    const { exitIp, traceLoc, warp } = exitInfo;
    const label = lookupLabel(exitIp);
    const cc = label ? label.cc : traceLoc;
    const city = label ? label.city : '';
    state.draws += 1;
    const rec = {
      time: new Date().toISOString(),
      n: state.draws,
      exitIp,
      cc,
      city,
      traceLoc,
      warp,
      endpoint: usedEndpoint,
    };
    state.lastResults.push(rec);
    if (state.lastResults.length > 50) state.lastResults.shift();
    state.currentExit = rec;
    log(`draw #${rec.n}: exit ${exitIp} label=${cc || '?'} ${city} traceLoc=${traceLoc} warp=${warp} via ${usedEndpoint}`);
    if (cc && RARE.has(cc)) {
      state.phase = 'hit';
      state.hit = { ...rec, accountToml: account, profileConf: profile };
      log('★★★ HIT ★★★', JSON.stringify({ exitIp, cc, city, endpoint: usedEndpoint }));
      log('--- winning wgcf-account.toml ---\n' + account);
      log('--- winning wgcf-profile.conf ---\n' + profile);
      log('--- end winning config (save this; container FS is ephemeral) ---');
      superviseHit(workDir, profile, usedEndpoint);
      return true;
    }
    stopWireproxy();
    await sleep(500);
    fs.rmSync(workDir, { recursive: true, force: true });
    return false;
  } catch (e) {
    state.lastError = `${new Date().toISOString()} ${e.message}`;
    log('draw error:', e.message);
    stopWireproxy();
    fs.rmSync(workDir, { recursive: true, force: true });
    throw e;
  }
}

function superviseHit(workDir, profile, endpoint) {
  // Keep the winning tunnel up; restart wireproxy if it dies, and watch
  // for exit drift every 5 minutes.
  const proc = wireproxyProc;
  if (proc) {
    proc.on('exit', (code) => {
      if (state.phase !== 'hit') return;
      log(`wireproxy exited (code ${code}) after hit; restarting with winning config`);
      setTimeout(() => {
        if (state.phase === 'hit') {
          startWireproxy(workDir, profile, endpoint);
          superviseHit(workDir, profile, endpoint);
        }
      }, 3000);
    });
  }
  const driftTimer = setInterval(async () => {
    if (state.phase !== 'hit') {
      clearInterval(driftTimer);
      return;
    }
    try {
      const { exitIp, traceLoc } = await checkExit();
      const label = lookupLabel(exitIp);
      const cc = label ? label.cc : traceLoc;
      state.currentExit = { time: new Date().toISOString(), exitIp, cc, city: label?.city || '', traceLoc };
      if (exitIp !== state.hit.exitIp) {
        log(`exit drift: was ${state.hit.exitIp} (${state.hit.cc}), now ${exitIp} (${cc})`);
        if (!RARE.has(cc) && AUTO_REDRAW) {
          log('AUTO_REDRAW on: resuming draws');
          clearInterval(driftTimer);
          state.phase = 'drawing';
          state.hit = null;
          stopWireproxy();
          drawLoop();
        }
      }
    } catch (e) {
      log('drift check failed:', e.message);
    }
  }, 5 * 60 * 1000);
}

async function drawLoop() {
  state.phase = 'drawing';
  while (state.phase === 'drawing') {
    try {
      const hit = await drawOnce();
      if (hit) return;
      await sleep(DRAW_INTERVAL_MS);
    } catch (e) {
      // Registration failures are usually rate limits: back off.
      state.phase = 'backoff';
      log('backing off 60s');
      await sleep(60000);
      if (state.phase === 'backoff') state.phase = 'drawing';
    }
  }
}

// ---------- HTTP + VLESS ----------
function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);
if (!UUID_BYTES) log('WARNING: UUID env var missing/invalid; /ws will reject everyone');

function parseVlessHeader(buf) {
  if (buf.length < 18) return null;
  const version = buf[0];
  if (!UUID_BYTES || !buf.subarray(1, 17).equals(UUID_BYTES)) throw new Error('bad uuid');
  let off = 18 + buf[17];
  if (buf.length < off + 4) return null;
  const command = buf[off];
  off += 1;
  if (command !== 1) throw new Error('only TCP supported');
  const port = buf.readUInt16BE(off);
  off += 2;
  const addrType = buf[off];
  off += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < off + 4) return null;
    host = Array.from(buf.subarray(off, off + 4)).join('.');
    off += 4;
  } else if (addrType === 2) {
    if (buf.length < off + 1) return null;
    const len = buf[off];
    if (buf.length < off + 1 + len) return null;
    host = buf.subarray(off + 1, off + 1 + len).toString('utf8');
    off += 1 + len;
  } else if (addrType === 3) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':');
    off += 16;
  } else {
    throw new Error('bad address type');
  }
  return { version, host, port, payloadOffset: off };
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const tokenOk = SUB_TOKEN && url.searchParams.get('token') === SUB_TOKEN;
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (url.pathname === '/sub') {
    if (SUB_TOKEN && !tokenOk) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('forbidden');
      return;
    }
    const host = (req.headers.host || '').split(':')[0];
    const link =
      `vless://${UUID}@${host}:443?encryption=none&security=tls&sni=${host}` +
      `&type=ws&host=${host}&path=${encodeURIComponent('/ws')}#${encodeURIComponent(REMARK)}`;
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(Buffer.from(link, 'utf8').toString('base64'));
    return;
  }
  if (url.pathname === '/status') {
    if (!tokenOk) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('forbidden');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(state, null, 2));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('not found');
});

const wss = new WebSocketServer({ noServer: true });
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws') {
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    let early = null;
    const proto = req.headers['sec-websocket-protocol'];
    if (proto) {
      try {
        early = Buffer.from(proto.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      } catch (e) {}
    }
    handleVless(ws, early);
  });
});

function handleVless(ws, earlyData) {
  let buffer = Buffer.alloc(0);
  let tcp = null;
  let headerDone = false;
  let closed = false;
  const cleanup = () => {
    if (closed) return;
    closed = true;
    try { ws.close(); } catch (e) {}
    if (tcp) tcp.destroy();
  };
  const onData = async (chunk) => {
    if (headerDone) {
      if (tcp && tcp.writable) tcp.write(chunk);
      return;
    }
    buffer = Buffer.concat([buffer, chunk]);
    let parsed;
    try {
      parsed = parseVlessHeader(buffer);
    } catch (e) {
      cleanup();
      return;
    }
    if (!parsed) return;
    headerDone = true;
    const rest = buffer.subarray(parsed.payloadOffset);
    buffer = Buffer.alloc(0);
    try {
      // Outbound always via the WARP tunnel; fail closed if it is down so
      // the exit is never the container's own datacenter IP.
      tcp = await socks5Connect(parsed.host, parsed.port, 15000);
    } catch (e) {
      cleanup();
      return;
    }
    if (ws.readyState === ws.OPEN) ws.send(Buffer.from([parsed.version, 0]));
    if (rest.length && tcp.writable) tcp.write(rest);
    tcp.on('data', (data) => {
      if (ws.readyState === ws.OPEN) ws.send(data);
    });
    tcp.on('error', cleanup);
    tcp.on('close', cleanup);
  };
  ws.on('message', onData);
  ws.on('close', cleanup);
  ws.on('error', cleanup);
  if (earlyData && earlyData.length) onData(earlyData);
}

process.on('SIGTERM', () => {
  stopWireproxy();
  process.exit(0);
});

server.listen(PORT, async () => {
  log(`listening on ${PORT}, remark=${REMARK}, rare=${[...RARE].join(',')}`);
  await fetchGeo();
  setInterval(fetchGeo, 6 * 60 * 60 * 1000);
  drawLoop();
});
