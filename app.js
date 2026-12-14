// WARP draw station + VLESS-over-WebSocket node.
//
// Draw loop: register a fresh free WARP account (wgcf), bring up a userspace
// WireGuard tunnel (wireproxy) as a local SOCKS5 proxy, check the exit IP's
// country label against Cloudflare's published warp-egress geofeed, and
// repeat until a rare-country exit (default list includes CN) is drawn.
// On a hit, drawing stops and the winning tunnel is kept up.
//
// The latest successful draw (hit or not) is promoted to the main SOCKS5
// port, so the VLESS node stays usable with the current exit while the
// lottery continues on a separate test port.
//
// HTTP:  GET /        -> "ok"
//        GET /sub     -> base64 subscription with one VLESS link
//        GET /status  -> JSON draw state (requires SUB_TOKEN if set)
// WS:    /ws         -> VLESS; outbound always via wireproxy SOCKS5
//                       (fails closed if the tunnel is down)
//
// Env: PORT (default 8080), UUID, SUB_TOKEN, REMARK (default 新加坡机房),
//      DRAW_INTERVAL_MS (default 60000), RARE (comma list), AUTO_REDRAW=1

'use strict';

const http = require('http');
const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');
const WebSocket = require('ws');

const PORT = parseInt(process.env.PORT || '8080', 10);
const UUID = (process.env.UUID || crypto.randomUUID()).toLowerCase();
const SUB_TOKEN = process.env.SUB_TOKEN || '';
const REMARK = process.env.REMARK || '新加坡机房';
const DRAW_INTERVAL_MS = parseInt(process.env.DRAW_INTERVAL_MS || '60000', 10);
const AUTO_REDRAW = process.env.AUTO_REDRAW === '1';
const RARE = new Set(
  (process.env.RARE ||
    'CN,EH,IO,MS,PF,ST,GG,PM,GP,NF,VI,VG,WF,BQ,SX,GL,CX,TF,IM,FK,PW,MP,AQ,SJ,HM,BV,VC,FJ,FO,NU,TC')
    .split(',')
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean)
);

const SOCKS_HOST = '127.0.0.1';
const MAIN_SOCKS_PORT = 40000; // VLESS outbound; latest good draw lives here
const TEST_SOCKS_PORT = 40001; // drawing tests happen here
const GEO_FEED_URL = 'https://api.cloudflare.com/warp-egress-ip-ranges.csv';
const WGCF_BIN = process.env.WGCF_BIN || 'wgcf';
const WIREPROXY_BIN = process.env.WIREPROXY_BIN || 'wireproxy';

const state = {
  startedAt: new Date().toISOString(),
  phase: 'starting', // starting | drawing | backoff | hit
  draws: 0,
  lastResults: [],
  currentExit: null,
  hit: null,
  lastError: null,
  lastError6: null,
  geoEntries: 0,
};

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- geo feed
// Feed rows look like: 104.28.20.0/32,CN,CN-44,Shenzhen,
// and IPv6 rows like: 2a09:bac1:1980::/64,CN,,Hangzhou,
// Most CN-labelled exits are IPv6 /64s, so index those too.
const geoExact = new Map();
const geo24 = new Map();
const geo6_64 = new Map(); // top-64-bits hex -> {cc, city}
const geo6Other = []; // {net: BigInt masked, bits, cc, city}, longest first

function ip6ToBigInt(ip) {
  let [head, tail] = ip.split('::');
  const headParts = head ? head.split(':').filter(Boolean) : [];
  const tailParts = tail ? tail.split(':').filter(Boolean) : [];
  const missing = 8 - headParts.length - tailParts.length;
  const parts = headParts.concat(Array(Math.max(missing, 0)).fill('0'), tailParts);
  let n = 0n;
  for (const p of parts.slice(0, 8)) n = (n << 16n) | BigInt(parseInt(p || '0', 16));
  return n;
}

async function loadGeoFeed() {
  const res = await fetch(GEO_FEED_URL);
  if (!res.ok) throw new Error(`geo feed HTTP ${res.status}`);
  const text = await res.text();
  for (const line of text.split('\n')) {
    const parts = line.split(',');
    if (parts.length < 2) continue;
    const cidr = parts[0].trim();
    const cc = parts[1].trim().toUpperCase();
    const city = (parts[3] || '').trim();
    if (!cidr || !cc) continue;
    const [ip, bits] = cidr.split('/');
    if (ip.includes(':')) {
      const b = parseInt(bits || '128', 10);
      const addr = ip6ToBigInt(ip);
      if (b === 64) geo6_64.set((addr >> 64n).toString(16), { cc, city });
      else {
        const shift = BigInt(128 - b);
        geo6Other.push({ net: (addr >> shift) << shift, bits: b, cc, city });
      }
    } else if (bits === '32' || bits === undefined) geoExact.set(ip, { cc, city });
    else if (bits === '24') geo24.set(ip.split('.').slice(0, 3).join('.'), { cc, city });
  }
  geo6Other.sort((a, b) => b.bits - a.bits);
  state.geoEntries = geoExact.size + geo24.size + geo6_64.size + geo6Other.length;
  log(`geo feed loaded: ${geoExact.size} exact, ${geo24.size} /24, ${geo6_64.size} v6/64, ${geo6Other.length} v6 other entries`);
}

function lookupLabel(ip) {
  if (geoExact.has(ip)) return geoExact.get(ip);
  const p24 = ip.split('.').slice(0, 3).join('.');
  return geo24.get(p24) || null;
}

function lookupLabel6(ip) {
  const addr = ip6ToBigInt(ip);
  const hit64 = geo6_64.get((addr >> 64n).toString(16));
  if (hit64) return hit64;
  for (const e of geo6Other) {
    const shift = BigInt(128 - e.bits);
    if (((addr >> shift) << shift) === e.net) return { cc: e.cc, city: e.city };
  }
  return null;
}

// ------------------------------------------------------------ socks5 client
function socks5Connect(socksPort, dstHost, dstPort, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(socksPort, SOCKS_HOST);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error('socks5 timeout'));
    }, timeoutMs);
    let stage = 0;
    let buf = Buffer.alloc(0);
    sock.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    sock.on('connect', () => {
      sock.write(Buffer.from([0x05, 0x01, 0x00])); // no-auth
    });
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0) {
        if (buf.length < 2) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x00) {
          clearTimeout(timer);
          sock.destroy();
          return reject(new Error('socks5 auth rejected'));
        }
        buf = buf.subarray(2);
        stage = 1;
        let req;
        if (dstHost.includes(':')) {
          // IPv6 literal: atyp 0x04 + 16 bytes
          const addr = ip6ToBigInt(dstHost);
          const ipBuf = Buffer.alloc(16);
          for (let i = 15; i >= 0; i--) ipBuf[i] = Number((addr >> BigInt((15 - i) * 8)) & 0xffn);
          req = Buffer.concat([
            Buffer.from([0x05, 0x01, 0x00, 0x04]),
            ipBuf,
            Buffer.from([(dstPort >> 8) & 0xff, dstPort & 0xff]),
          ]);
        } else {
          const hostBuf = Buffer.from(dstHost, 'utf8');
          req = Buffer.concat([
            Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
            hostBuf,
            Buffer.from([(dstPort >> 8) & 0xff, dstPort & 0xff]),
          ]);
        }
        sock.write(req);
      } else if (stage === 1) {
        if (buf.length < 4) return;
        if (buf[1] !== 0x00) {
          clearTimeout(timer);
          sock.destroy();
          return reject(new Error(`socks5 connect failed rep=${buf[1]}`));
        }
        const atyp = buf[3];
        let need;
        if (atyp === 0x01) need = 4 + 4 + 2;
        else if (atyp === 0x03) {
          if (buf.length < 5) return;
          need = 4 + 1 + buf[4] + 2;
        } else if (atyp === 0x04) need = 4 + 16 + 2;
        else {
          clearTimeout(timer);
          sock.destroy();
          return reject(new Error('socks5 bad atyp'));
        }
        if (buf.length < need) return;
        const rest = buf.subarray(need);
        clearTimeout(timer);
        sock.removeAllListeners('data');
        sock.removeAllListeners('error');
        resolve({ socket: sock, rest });
      }
    });
  });
}

// HTTPS GET through the tunnel SOCKS5. Returns body text.
async function httpsGetViaSocks(socksPort, host, reqPath, timeoutMs = 12000, sniHost) {
  const tls = require('tls');
  const { socket, rest } = await socks5Connect(socksPort, host, 443, timeoutMs);
  const name = sniHost || host;
  return new Promise((resolve, reject) => {
    const tlsSock = tls.connect({ socket, servername: name }, () => {
      tlsSock.write(
        `GET ${reqPath} HTTP/1.1\r\nHost: ${name}\r\nUser-Agent: warp-draw\r\nConnection: close\r\n\r\n`
      );
    });
    const timer = setTimeout(() => {
      tlsSock.destroy();
      reject(new Error('https timeout'));
    }, timeoutMs);
    let data = rest && rest.length ? [rest] : [];
    tlsSock.on('data', (c) => data.push(c));
    tlsSock.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    tlsSock.on('end', () => {
      clearTimeout(timer);
      const raw = Buffer.concat(data).toString('utf8');
      const idx = raw.indexOf('\r\n\r\n');
      resolve(idx >= 0 ? raw.slice(idx + 4) : raw);
    });
  });
}

// Check exit via Cloudflare trace. Use the IPv4 literal 1.1.1.1 so the
// reported exit is IPv4, which is what the geofeed labels (CN exits are
// IPv4 /32s). Falls back to www.cloudflare.com.
async function checkExit(socksPort, timeoutMs = 12000) {
  let body;
  try {
    body = await httpsGetViaSocks(socksPort, '1.1.1.1', '/cdn-cgi/trace', timeoutMs);
  } catch (_) {
    body = await httpsGetViaSocks(socksPort, 'www.cloudflare.com', '/cdn-cgi/trace', timeoutMs);
  }
  const kv = {};
  for (const line of body.split('\n')) {
    const i = line.indexOf('=');
    if (i > 0) kv[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  if (!kv.ip) throw new Error('trace missing ip');
  return { exitIp: kv.ip, traceLoc: (kv.loc || '').toUpperCase(), warp: kv.warp || '', colo: (kv.colo || '').toUpperCase() };
}

// IPv6 exit check: trace via Cloudflare DNS IPv6 literal so the
// reported exit is the tunnel's IPv6 address. Most CN-labelled exits
// in the geofeed are IPv6 /64s, and the IPv6 exit changes per account
// while the IPv4 exit is pool-pinned. Returns null on any failure.
async function checkExit6(socksPort, timeoutMs = 8000) {
  // AAAA-only hostname first (domain atyp, wireproxy resolves to IPv6),
  // then Cloudflare trace via IPv6 literal.
  try {
    const body = await httpsGetViaSocks(socksPort, 'ipv6.icanhazip.com', '/', timeoutMs);
    const ip = body.trim().split('\n')[0].trim();
    if (ip.includes(':')) return { exitIp6: ip, traceLoc6: '' };
    state.lastError6 = `icanhazip returned non-v6: ${ip.slice(0, 40)}`;
  } catch (e) {
    state.lastError6 = `icanhazip: ${e.message}`;
  }
  try {
    const body = await httpsGetViaSocks(
      socksPort, '2606:4700:4700::1111', '/cdn-cgi/trace', timeoutMs, 'one.one.one.one'
    );
    const kv = {};
    for (const line of body.split('\n')) {
      const i = line.indexOf('=');
      if (i > 0) kv[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    }
    if (kv.ip && kv.ip.includes(':')) {
      return { exitIp6: kv.ip, traceLoc6: (kv.loc || '').toUpperCase() };
    }
    state.lastError6 += ` | trace ip=${kv.ip || 'none'}`;
  } catch (e) {
    state.lastError6 += ` | trace: ${e.message}`;
  }
  return null;
}

async function waitForExit(socksPort, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      return await checkExit(socksPort, Math.min(8000, deadline - Date.now()));
    } catch (e) {
      lastErr = e;
      await sleep(1500);
    }
  }
  throw lastErr || new Error('exit check timeout');
}

// ------------------------------------------------------------------- wgcf
function run(cmd, args, cwd, timeoutMs = 60000) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { cwd, timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) {
        err.message += `\nstdout: ${stdout}\nstderr: ${stderr}`;
        reject(err);
      } else resolve({ stdout, stderr });
    });
  });
}

async function registerAccount(workDir) {
  await run(WGCF_BIN, ['register', '--accept-tos'], workDir);
  await run(WGCF_BIN, ['generate'], workDir);
  const profile = fs.readFileSync(path.join(workDir, 'wgcf-profile.conf'), 'utf8');
  const account = fs.readFileSync(path.join(workDir, 'wgcf-account.toml'), 'utf8');
  return { profile, account };
}

// WARP WireGuard ingress ranges: engage.cloudflareclient.com resolves
// into 162.159.193.0/24; other published ingress ranges include
// 162.159.192.0/24, 162.159.195.0/24 and 188.114.96.0/22. Not every
// range is announced from every colo, so handshaking to a different
// range can land in a different Cloudflare colo and egress pool.
// Each draw shuffles the "doors" so the first attempt varies by range;
// engage hostname ports remain as proven fallbacks. Rotation stays
// within one account because registration is the rate-limited step.
function endpointCandidates() {
  const doors = ['engage.cloudflareclient.com:2408'];
  const ranges = ['162.159.192', '162.159.193', '162.159.195',
    '188.114.96', '188.114.97', '188.114.98', '188.114.99'];
  for (const r of ranges) {
    doors.push(`${r}.${1 + Math.floor(Math.random() * 20)}:2408`);
  }
  for (let i = doors.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [doors[i], doors[j]] = [doors[j], doors[i]];
  }
  return doors.concat([
    'engage.cloudflareclient.com:500',
    'engage.cloudflareclient.com:1701',
    'engage.cloudflareclient.com:4500',
  ]);
}

// wgcf writes Address/AllowedIPs as repeated lines (one per family).
// wireproxy's ini parser reads only the FIRST occurrence of a key, so
// the IPv6 Address and ::/0 AllowedIPs were silently dropped and the
// tunnel was IPv4-only -- IPv6 exit checks timed out at every station.
// Merge repeated Address/AllowedIPs/DNS lines into one comma line.
function mergeRepeatedKeys(conf) {
  for (const key of ['Address', 'AllowedIPs', 'DNS']) {
    const re = new RegExp(`^${key}\\s*=\\s*(.+)$`, 'gm');
    const values = [];
    let m;
    while ((m = re.exec(conf)) !== null) values.push(m[1].trim());
    if (values.length > 1) {
      let first = true;
      conf = conf.replace(re, () => {
        if (first) { first = false; return `${key} = ${values.join(', ')}`; }
        return '';
      });
    }
  }
  return conf.replace(/\n{3,}/g, '\n\n');
}

function toWireproxyConfig(profile, endpoint, socksPort) {
  let conf = mergeRepeatedKeys(profile.trim()) + '\n';
  if (endpoint) conf = conf.replace(/^Endpoint\s*=.*$/m, `Endpoint = ${endpoint}`);
  // Lower MTU on the main (browsing) tunnel only: with the default
  // 1280, larger TLS flights stall on this UDP path. But IPv6 needs a
  // minimum MTU of 1280 -- at 1260 the netstack drops IPv6 entirely
  // and exit checks time out. The test/draw tunnel keeps 1280 so both
  // families can be checked; only small trace requests run there.
  const mtu = socksPort === MAIN_SOCKS_PORT ? 1260 : 1280;
  if (/^MTU\s*=/m.test(conf)) conf = conf.replace(/^MTU\s*=.*$/m, `MTU = ${mtu}`);
  else conf = conf.replace(/\[Interface\]/, `[Interface]\nMTU = ${mtu}`);
  if (!/PersistentKeepalive/i.test(conf)) {
    conf = conf.replace(/(\[Peer\][\s\S]*?)(\n\[|$)/, (m, peer, tail) =>
      peer.trimEnd() + '\nPersistentKeepalive = 25\n' + (tail === '\n[' ? '\n[' : '')
    );
  }
  conf += `\n[Socks5]\nBindAddress = ${SOCKS_HOST}:${socksPort}\n`;
  return conf;
}

let mainProc = null;
let testProc = null;

function spawnWireproxy(workDir, profile, endpoint, socksPort) {
  const confPath = path.join(workDir, `wireproxy-${socksPort}.conf`);
  fs.writeFileSync(confPath, toWireproxyConfig(profile, endpoint, socksPort));
  const proc = spawn(WIREPROXY_BIN, ['-c', confPath], { stdio: ['ignore', 'pipe', 'pipe'] });
  proc.stdout.on('data', (d) => process.stdout.write(`[wireproxy:${socksPort}] ${d}`));
  proc.stderr.on('data', (d) => process.stderr.write(`[wireproxy:${socksPort}] ${d}`));
  proc.on('error', (e) => log(`wireproxy spawn error: ${e.message}`));
  return proc;
}

function killProc(proc) {
  if (proc && !proc.killed) {
    try { proc.kill('SIGTERM'); } catch (_) {}
  }
}

// Promote a proven profile+endpoint to the main SOCKS port so the VLESS
// node egresses through the latest good draw.
async function promoteToMain(workDir, profile, endpoint) {
  killProc(mainProc);
  await sleep(300);
  mainProc = spawnWireproxy(workDir, profile, endpoint, MAIN_SOCKS_PORT);
  const proc = mainProc;
  proc.on('exit', () => { if (mainProc === proc) mainProc = null; });
  // Best-effort verify; the test instance just proved this config works.
  try {
    const info = await waitForExit(MAIN_SOCKS_PORT, 15000);
    log(`main tunnel up: exit ${info.exitIp} loc=${info.traceLoc} via ${endpoint}`);
    return info;
  } catch (e) {
    log(`main tunnel verify failed: ${e.message}`);
    return null;
  }
}

function superviseHit(workDir, profile, endpoint) {
  const proc = mainProc;
  if (proc) {
    proc.on('exit', (code) => {
      if (state.phase !== 'hit') return;
      log(`main wireproxy exited (code ${code}) after hit; restarting winning config`);
      setTimeout(async () => {
        if (state.phase !== 'hit') return;
        await promoteToMain(workDir, profile, endpoint);
        superviseHit(workDir, profile, endpoint);
      }, 3000);
    });
  }
  // Drift check every 5 minutes.
  const driftTimer = setInterval(async () => {
    if (state.phase !== 'hit') {
      clearInterval(driftTimer);
      return;
    }
    try {
      const { exitIp, traceLoc } = await checkExit(MAIN_SOCKS_PORT);
      const label = lookupLabel(exitIp);
      const cc = label ? label.cc : traceLoc;
      log(`hit drift check: exit ${exitIp} label=${cc || '?'}`);
      if (AUTO_REDRAW && !(cc && RARE.has(cc))) {
        log('exit drifted out of rare list; resuming draws (AUTO_REDRAW=1)');
        state.phase = 'drawing';
        state.hit = null;
        clearInterval(driftTimer);
        drawLoop();
      }
    } catch (e) {
      log(`hit drift check failed: ${e.message}`);
    }
  }, 5 * 60 * 1000);
}

// -------------------------------------------------------------- draw loop
let drawSeq = 0;

async function drawOnce(baseDir) {
  state.phase = 'drawing';
  // Fresh directory per draw: wgcf register refuses to overwrite an
  // existing account file in the same directory.
  drawSeq += 1;
  const workDir = path.join(baseDir, `draw-${drawSeq}`);
  fs.mkdirSync(workDir, { recursive: true });
  let profile, account;
  try {
    ({ profile, account } = await registerAccount(workDir));
  } catch (e) {
    state.lastError = `${new Date().toISOString()} register failed: ${e.message.split('\n')[0]}`;
    log(`register failed: ${e.message}`);
    return 'register-failed';
  }
  let exitInfo = null;
  let usedEndpoint = null;
  let lastErr = null;
  for (const endpoint of endpointCandidates()) {
    killProc(testProc);
    await sleep(300);
    testProc = spawnWireproxy(workDir, profile, endpoint, TEST_SOCKS_PORT);
    try {
      exitInfo = await waitForExit(TEST_SOCKS_PORT, 15000);
      usedEndpoint = endpoint;
      break;
    } catch (e) {
      lastErr = e;
      log(`endpoint ${endpoint} failed: ${e.message}`);
    }
  }
  let exit6Info = null;
  if (exitInfo) exit6Info = await checkExit6(TEST_SOCKS_PORT);
  killProc(testProc);
  testProc = null;
  if (!exitInfo) {
    state.lastError = `${new Date().toISOString()} all endpoints failed (last: ${lastErr && lastErr.message})`;
    log(state.lastError);
    return 'endpoints-failed';
  }
  const { exitIp, traceLoc, warp, colo } = exitInfo;
  const label = lookupLabel(exitIp);
  const cc = label ? label.cc : traceLoc;
  const city = label ? label.city : '';
  const exitIp6 = exit6Info ? exit6Info.exitIp6 : '';
  const label6 = exitIp6 ? lookupLabel6(exitIp6) : null;
  const cc6 = label6 ? label6.cc : (exit6Info ? exit6Info.traceLoc6 : '');
  const city6 = label6 ? label6.city : '';
  state.draws += 1;
  const rec = {
    time: new Date().toISOString(),
    n: state.draws,
    exitIp,
    cc,
    city,
    traceLoc,
    colo: colo || '',
    warp,
    endpoint: usedEndpoint,
    exitIp6,
    cc6,
    city6,
  };
  state.lastResults.push(rec);
  if (state.lastResults.length > 50) state.lastResults.shift();
  state.currentExit = rec;
  log(`draw #${rec.n}: exit ${exitIp} label=${cc || '?'} ${city} traceLoc=${traceLoc} colo=${colo || '?'} warp=${warp} via ${usedEndpoint} | v6 ${exitIp6 || '-'} label=${cc6 || '?'} ${city6}`);
  const isHit = !!((cc && RARE.has(cc)) || (cc6 && RARE.has(cc6)));
  // Promoting replaces the main tunnel and drops live client connections,
  // so only do it on a hit or when the main tunnel is down.
  if (isHit || !mainProc || mainProc.killed || mainProc.exitCode !== null) {
    await promoteToMain(workDir, profile, usedEndpoint);
  }
  if (isHit) {
    state.phase = 'hit';
    state.hit = { ...rec, accountToml: account, profileConf: profile };
    log('★★★ HIT ★★★', JSON.stringify({ exitIp, cc, city, endpoint: usedEndpoint }));
    log('--- winning wgcf-account.toml ---\n' + account);
    log('--- winning wgcf-profile.conf ---\n' + profile);
    log('--- end winning config (save this; container FS is ephemeral) ---');
    superviseHit(workDir, profile, usedEndpoint);
    return 'hit';
  }
  return 'ok';
}

async function drawLoop() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'warp-draw-'));
  while (state.phase !== 'hit') {
    const result = await drawOnce(workDir).catch((e) => {
      state.lastError = `${new Date().toISOString()} ${e.message}`;
      log(`draw error: ${e.message}`);
      return 'error';
    });
    if (result === 'hit') break;
    // Handshake/registration rate limiting is per source IP and this
    // container may share an egress IP, so keep the cadence gentle.
    const wait =
      result === 'ok' ? DRAW_INTERVAL_MS :
      result === 'register-failed' ? 120000 :
      180000;
    state.phase = result === 'ok' ? 'drawing' : 'backoff';
    log(`next draw in ${Math.round(wait / 1000)}s`);
    await sleep(wait);
  }
}

// ------------------------------------------------------------------- VLESS
function uuidToBytes(uuid) {
  return Buffer.from(uuid.replace(/-/g, ''), 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);

async function handleVless(ws, firstChunk) {
  // Queue every incoming message from the start: the client sends its
  // first payload (e.g. TLS ClientHello) right after the header, while we
  // are still connecting upstream; unlistened WS messages would be lost.
  const queue = [firstChunk];
  let waiter = null;
  let socket = null;
  ws.on('message', (data) => {
    const chunk = Buffer.from(data);
    if (socket && !socket.destroyed) socket.write(chunk);
    else if (waiter) { const w = waiter; waiter = null; w(chunk); }
    else queue.push(chunk);
  });
  // VLESS header: ver(1) uuid(16) addonLen(1) addon cmd(1) port(2) atyp(1) addr
  let buf = queue.shift();
  const needMore = () => new Promise((resolve) => {
    if (queue.length) resolve(queue.shift());
    else waiter = resolve;
  });
  while (buf.length < 18) buf = Buffer.concat([buf, await needMore()]);
  if (buf[0] !== 0) throw new Error('bad vless version');
  if (!buf.subarray(1, 17).equals(UUID_BYTES)) throw new Error('bad uuid');
  const addonLen = buf[17];
  while (buf.length < 18 + addonLen + 4) buf = Buffer.concat([buf, await needMore()]);
  let off = 18 + addonLen;
  const cmd = buf[off]; off += 1;
  if (cmd !== 1) throw new Error(`unsupported cmd ${cmd}`); // TCP only
  const port = buf.readUInt16BE(off); off += 2;
  const atyp = buf[off]; off += 1;
  let host;
  if (atyp === 1) {
    while (buf.length < off + 4) buf = Buffer.concat([buf, await needMore()]);
    host = [...buf.subarray(off, off + 4)].join('.'); off += 4;
  } else if (atyp === 2) {
    while (buf.length < off + 1) buf = Buffer.concat([buf, await needMore()]);
    const len = buf[off]; off += 1;
    while (buf.length < off + len) buf = Buffer.concat([buf, await needMore()]);
    host = buf.subarray(off, off + len).toString('utf8'); off += len;
  } else if (atyp === 3) {
    while (buf.length < off + 16) buf = Buffer.concat([buf, await needMore()]);
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':'); off += 16;
  } else {
    throw new Error(`bad atyp ${atyp}`);
  }
  const payload = buf.subarray(off);

  // Resolve domains to IPv4 first: wireproxy may prefer AAAA and the
  // tunnel's IPv6 return path can blackhole, which looks like "connected
  // but pages never load". Fall back to the domain if resolution fails.
  let dialHost = host;
  if (atyp === 2) {
    try {
      const addrs = await require('dns').promises.resolve4(host);
      if (addrs && addrs.length) dialHost = addrs[0];
    } catch (_) {}
  }
  const conn = await socks5Connect(MAIN_SOCKS_PORT, dialHost, port, 15000);
  socket = conn.socket;
  const rest = conn.rest;
  let upBytes = 0;
  let downBytes = 0;
  ws.send(Buffer.from([0, 0])); // VLESS response header
  if (rest && rest.length) { downBytes += rest.length; ws.send(rest); }
  if (payload.length) { upBytes += payload.length; socket.write(payload); }
  // Flush anything queued while connecting.
  while (queue.length) { const q = queue.shift(); upBytes += q.length; socket.write(q); }
  const origWrite = socket.write.bind(socket);
  socket.write = (chunk, ...args) => { upBytes += chunk.length; return origWrite(chunk, ...args); };
  socket.on('data', (data) => {
    downBytes += data.length;
    if (ws.readyState === WebSocket.OPEN) ws.send(data);
  });
  let logged = false;
  const cleanup = () => {
    if (!logged) {
      logged = true;
      log(`vless ${host}:${port} via ${dialHost} up=${upBytes} down=${downBytes}`);
    }
    try { socket.destroy(); } catch (_) {}
    try { ws.close(); } catch (_) {}
  };
  ws.on('close', cleanup);
  ws.on('error', cleanup);
  socket.on('close', cleanup);
  socket.on('error', cleanup);
}

// -------------------------------------------------------------------- HTTP
function vlessLink(host) {
  const params = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: host,
    type: 'ws',
    host,
    path: '/ws',
  });
  return `vless://${UUID}@${host}:443?${params.toString()}#${encodeURIComponent(REMARK)}`;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const host = (req.headers.host || '').split(':')[0];
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  } else if (url.pathname === '/sub') {
    if (SUB_TOKEN && url.searchParams.get('token') !== SUB_TOKEN) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      return res.end('forbidden');
    }
    const body = Buffer.from(vlessLink(host) + '\n', 'utf8').toString('base64');
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(body);
  } else if (url.pathname === '/status') {
    if (SUB_TOKEN && url.searchParams.get('token') !== SUB_TOKEN) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'forbidden' }));
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(state, null, 2));
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  }
});

const wss = new WebSocket.Server({ noServer: true });
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws') {
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    ws.once('message', (data) => {
      handleVless(ws, Buffer.from(data)).catch((e) => {
        log(`vless error: ${e.message}`);
        try { ws.close(); } catch (_) {}
      });
    });
  });
});

server.listen(PORT, async () => {
  log(`listening on ${PORT}, remark=${REMARK}, rare=${[...RARE].join(',')}, drawInterval=${DRAW_INTERVAL_MS}ms`);
  // Keepalive self-ping for platforms that sleep idle free services
  // (e.g. Render spins down after 15 min without inbound traffic).
  // Set PUBLIC_URL to this service's public https URL to enable.
  const publicUrl = process.env.PUBLIC_URL;
  if (publicUrl) {
    const ping = () => fetch(publicUrl).catch(() => {});
    setInterval(ping, 10 * 60 * 1000);
    log(`keepalive self-ping every 10m: ${publicUrl}`);
  }
  try {
    await loadGeoFeed();
  } catch (e) {
    log(`geo feed load failed: ${e.message} (labels will fall back to trace loc)`);
  }
  drawLoop().catch((e) => log(`draw loop crashed: ${e.message}`));
});
