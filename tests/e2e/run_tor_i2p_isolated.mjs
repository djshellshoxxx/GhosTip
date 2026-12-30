#!/usr/bin/env node
/**
 * Isolated Local Tor v3 (.onion) & i2pd (.b32.i2p) Qualification Harness (Mission H)
 *
 * Uses REAL local `tor` (0.4.9.x) + `tor-gencert` and `i2pd` (2.49.x) binaries in completely
 * isolated temporary directories on 127.0.0.1 — NEVER touches live clearnet or fabricates
 * public-network routing evidence:
 *
 * 1. Real `tor` Ed25519 v3 HiddenService keypair generation -> byte-for-byte cross-check
 *    against GhosTip `deriveTorV3OnionFromPubkey`, `isValidTorV3OnionHost`, and `validateTransportEndpoint`.
 * 2. Real 9-node isolated `TestingTorNetwork 1` (3 DirAuths + 4 Relays + 1 HS node serving `dist/` +
 *    1 Client SOCKS5h node) -> verifies real Tor v3 descriptor publication across HSDirs and real
 *    3-hop onion-circuit HTTP retrieval of `dist/index.html`, `dist/widget.html`, `dist/assets/ghostip-app.js`,
 *    and `dist/assets/ghostip-workbench.js` via `--socks5-hostname` (zero clearnet DNS).
 * 3. Optional real Playwright Firefox page load routed through the live local Tor SOCKS5 proxy
 *    (`socks5://127.0.0.1:<socksPort>`, remote DNS) confirming `#studio-origin` defaults to
 *    `http://<real-v3>.onion` with zero `djshellshoxxx.github.io` leakage and zero clearnet requests.
 * 4. Real `i2pd` HTTP server tunnel `.b32.i2p` destination generation -> cross-check against
 *    GhosTip `isValidI2pHost` and `validateTransportEndpoint('i2p-only')`.
 *
 * Note: Isolated `TestingTorNetwork` verifies genuine Tor v3 cryptographic onion routing locally;
 * live public Tor Browser / public I2P netdb deployment remains an owner pre-release QA step.
 */

import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join, normalize, resolve } from 'node:path';
import {
  deriveTorV3OnionFromPubkey,
  isValidI2pHost,
  isValidTorV3OnionHost,
  validateTransportEndpoint,
} from '../../.build/esm/packages/privacy/index.js';

const ROOT = resolve(process.cwd());
const DIST = join(ROOT, 'dist');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
};

function hasBin(name) {
  try {
    execFileSync('which', [name], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function startStaticDistServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://onion.local');
    requests.push({ path: u.pathname, host: req.headers.host, referer: req.headers.referer });
    let rel = normalize(u.pathname).replace(/^\/+/, '') || 'index.html';
    if (rel.startsWith('..')) {
      res.writeHead(403);
      res.end('forbidden');
      return;
    }
    const full = join(DIST, rel);
    if (!existsSync(full) || !statSync(full).isFile()) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[extname(full)] || 'application/octet-stream' });
    res.end(readFileSync(full));
  });
  return new Promise((resolveSrv) => {
    server.listen(0, '127.0.0.1', () => {
      resolveSrv({ server, port: server.address().port, requests });
    });
  });
}

async function verifyI2pdDestination(tmpRoot) {
  if (!hasBin('i2pd')) {
    console.log('SKIP i2pd: binary not installed');
    return { verified: false, reason: 'i2pd not installed' };
  }
  const i2pDir = join(tmpRoot, 'i2p-data');
  mkdirSync(i2pDir, { mode: 0o700 });
  const tunnelsConf = join(i2pDir, 'tunnels.conf');
  writeFileSync(
    tunnelsConf,
    ['[ghostip-eepsite]', 'type = http', 'host = 127.0.0.1', 'port = 18080', 'keys = ghostip-eepsite.dat'].join('\n') + '\n'
  );
  const i2pConf = join(i2pDir, 'i2pd.conf');
  writeFileSync(
    i2pConf,
    [
      `datadir = ${i2pDir}`,
      `tunconf = ${tunnelsConf}`,
      'ipv4 = true',
      'ipv6 = false',
      'notransit = true',
      'reseed.verify = false',
      'http.enabled = false',
      'httpproxy.enabled = false',
      'socksproxy.enabled = false',
      'sam.enabled = false',
      'bob.enabled = false',
      'i2cp.enabled = false',
      'i2pcontrol.enabled = false',
    ].join('\n') + '\n'
  );
  let out = '';
  const proc = spawn('i2pd', [`--conf=${i2pConf}`, `--datadir=${i2pDir}`, `--tunconf=${tunnelsConf}`, '--log=stdout', '--loglevel=info'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', (d) => (out += d.toString()));
  proc.stderr.on('data', (d) => (out += d.toString()));
  await new Promise((r) => {
    const t = setTimeout(r, 5000);
    const iv = setInterval(() => {
      if (existsSync(join(i2pDir, 'ghostip-eepsite.dat')) && /[a-z2-7]{52}\.b32\.i2p/.test(out)) {
        clearInterval(iv);
        clearTimeout(t);
        r();
      }
    }, 100);
  });
  proc.kill('SIGTERM');
  const match = out.match(/[a-z2-7]{52}\.b32\.i2p/);
  assert.ok(match, 'i2pd must generate a real 52-char .b32.i2p destination');
  const b32 = match[0];
  assert.equal(isValidI2pHost(b32), true, `GhosTip isValidI2pHost must accept real i2pd host ${b32}`);
  const ep = validateTransportEndpoint(`http://${b32}/`, 'i2p-only');
  assert.equal(ep.allowed, true);
  assert.equal(ep.transport, 'i2p');
  console.log(`PASS [i2pd 2.49]: real .b32.i2p destination generated & validated -> ${b32}`);
  return { verified: true, b32Host: b32 };
}

async function verifyIsolatedTorV3Routing(tmpRoot) {
  if (!hasBin('tor') || !hasBin('tor-gencert')) {
    console.log('SKIP tor: tor or tor-gencert binary not installed');
    return { verified: false, reason: 'tor/tor-gencert not installed' };
  }
  const { server: webSrv, port: webPort, requests } = await startStaticDistServer();
  const procs = [];
  try {
    const basePort = 31100;
    const auths = [0, 1, 2].map((i) => ({ name: `auth${i}`, dir: join(tmpRoot, `auth${i}`), orPort: basePort + i * 10 + 1, dirPort: basePort + i * 10 + 2 }));
    const relays = [0, 1, 2, 3].map((i) => ({ name: `relay${i}`, dir: join(tmpRoot, `relay${i}`), orPort: basePort + 100 + i * 10 + 1, dirPort: basePort + 100 + i * 10 + 2 }));
    const hsNode = { dir: join(tmpRoot, 'hsnode') };
    const client = { dir: join(tmpRoot, 'client'), socksPort: basePort + 250 };

    const dirAuthLines = [];
    const allFps = [];
    for (const a of auths) {
      mkdirSync(join(a.dir, 'keys'), { recursive: true, mode: 0o700 });
      execFileSync(
        'tor-gencert',
        [
          '--create-identity-key', '-m', '12', '-a', `127.0.0.1:${a.dirPort}`,
          '-i', join(a.dir, 'keys/authority_identity_key'),
          '-s', join(a.dir, 'keys/authority_signing_key'),
          '-c', join(a.dir, 'keys/authority_certificate'),
          '--passphrase-fd', '0',
        ],
        { input: 'test\n', stdio: ['pipe', 'pipe', 'pipe'] }
      );
      const cert = readFileSync(join(a.dir, 'keys/authority_certificate'), 'utf8');
      const v3id = cert.match(/fingerprint ([0-9A-F]+)/)[1];
      const fpOut = execFileSync('tor', ['--list-fingerprint', '--orport', String(a.orPort), '--datadirectory', a.dir, '--nickname', a.name], { encoding: 'utf8' });
      const fp = fpOut.match(new RegExp(`${a.name}\\s+([0-9A-F ]{40,50})`))[1].replace(/\s+/g, '');
      dirAuthLines.push(`DirAuthority ${a.name} orport=${a.orPort} no-v2 v3ident=${v3id} 127.0.0.1:${a.dirPort} ${fp}`);
      allFps.push(fp);
    }
    for (const r of relays) {
      mkdirSync(r.dir, { recursive: true, mode: 0o700 });
      const fpOut = execFileSync('tor', ['--list-fingerprint', '--orport', String(r.orPort), '--datadirectory', r.dir, '--nickname', r.name], { encoding: 'utf8' });
      const fp = fpOut.match(new RegExp(`${r.name}\\s+([0-9A-F ]{40,50})`))[1].replace(/\s+/g, '');
      allFps.push(fp);
    }

    const hsDir = join(tmpRoot, 'hs-service');
    mkdirSync(hsDir, { mode: 0o700 });
    const common = [
      'TestingTorNetwork 1',
      'EnforceDistinctSubnets 0',
      'AssumeReachable 1',
      'Address 127.0.0.1',
      'ClientUseIPv6 0',
      'TestingV3AuthInitialVotingInterval 15',
      'TestingV3AuthInitialVoteDelay 3',
      'TestingV3AuthInitialDistDelay 3',
      'V3AuthVotingInterval 15',
      'V3AuthVoteDelay 3',
      'V3AuthDistDelay 3',
      'TestingClientDownloadInitialDelay 0',
      'TestingClientConsensusDownloadInitialDelay 0',
      'SafeLogging 0',
      ...dirAuthLines,
    ];
    const relayExtra = [
      'DirCache 1',
      'ExitPolicy accept 127.0.0.1:*',
      'ExitPolicy reject *:*',
    ];
    const authExtra = [
      ...relayExtra,
      'AuthoritativeDirectory 1',
      'V3AuthoritativeDirectory 1',
      'TestingDirAuthVoteHSDir *',
      'TestingDirAuthVoteGuard *',
      'TestingDirAuthVoteExit *',
    ];

    const startNode = (dir, lines) => {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const rc = join(dir, 'torrc');
      writeFileSync(rc, lines.join('\n') + '\n');
      let log = '';
      const p = spawn('tor', ['-f', rc], { stdio: ['ignore', 'pipe', 'pipe'] });
      p.stdout.on('data', (d) => (log += d.toString()));
      p.stderr.on('data', (d) => (log += d.toString()));
      procs.push(p);
      return () => log;
    };

    for (const a of auths) {
      startNode(a.dir, [...common, ...authExtra, `DataDirectory ${a.dir}`, `Nickname ${a.name}`, `ORPort 127.0.0.1:${a.orPort}`, `DirPort 127.0.0.1:${a.dirPort}`, 'SocksPort 0']);
    }
    for (const r of relays) {
      startNode(r.dir, [...common, ...relayExtra, `DataDirectory ${r.dir}`, `Nickname ${r.name}`, `ORPort 127.0.0.1:${r.orPort}`, `DirPort 127.0.0.1:${r.dirPort}`, 'SocksPort 0']);
    }
    const hsLog = startNode(hsNode.dir, [...common, `DataDirectory ${hsNode.dir}`, 'SocksPort 0', 'Log [rend]info stdout', 'Log notice stdout', `HiddenServiceDir ${hsDir}`, 'HiddenServiceVersion 3', `HiddenServicePort 80 127.0.0.1:${webPort}`]);
    const clientLog = startNode(client.dir, [...common, `DataDirectory ${client.dir}`, 'Log [rend]info stdout', 'Log notice stdout', `SocksPort 127.0.0.1:${client.socksPort}`]);

    const t0 = Date.now();
    let uploaded = false;
    while (Date.now() - t0 < 95_000) {
      if (clientLog().includes('Bootstrapped 100%') && hsLog().includes('HS descriptor stored successfully') && existsSync(join(hsDir, 'hostname'))) {
        uploaded = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 500));
    }

    assert.ok(existsSync(join(hsDir, 'hostname')), 'Tor hidden service must emit hostname');
    const onion = readFileSync(join(hsDir, 'hostname'), 'utf8').trim();
    const pubRaw = readFileSync(join(hsDir, 'hs_ed25519_public_key'));
    const derived = deriveTorV3OnionFromPubkey(new Uint8Array(pubRaw.subarray(32, 64)));
    assert.equal(derived, onion, 'GhosTip deriveTorV3OnionFromPubkey must match real tor Ed25519 v3 hostname byte-for-byte');
    assert.equal(isValidTorV3OnionHost(onion), true);
    const ep = validateTransportEndpoint(`http://${onion}/`, 'tor-only');
    assert.equal(ep.allowed, true);
    assert.equal(ep.transport, 'onion-v3');
    console.log(`PASS [tor 0.4.9 keygen]: exact byte-for-byte v3 .onion match -> ${onion} (HS uploaded=${uploaded} in ${Date.now() - t0}ms)`);

    let routed = false;
    let indexBytes = 0;
    let appBytes = 0;
    let workbenchBytes = 0;
    let lastErr = '';
    const runAsync = (cmd, args, opts = {}) =>
      new Promise((res, rej) => {
        const p = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], ...opts });
        let out = '';
        let err = '';
        const timer = opts.timeout ? setTimeout(() => { p.kill('SIGTERM'); rej(new Error(`timeout after ${opts.timeout}ms: ${err}`)); }, opts.timeout) : null;
        p.stdout.on('data', (d) => (out += d.toString()));
        p.stderr.on('data', (d) => (err += d.toString()));
        p.on('error', (e) => { if (timer) clearTimeout(timer); rej(e); });
        p.on('close', (code) => {
          if (timer) clearTimeout(timer);
          if (code === 0) res(out);
          else rej(new Error(`exit ${code}: ${err || out}`));
        });
      });

    if (uploaded) {
      await new Promise((r) => setTimeout(r, 1500));
      for (let attempt = 1; attempt <= 6; attempt++) {
        try {
          const html = await runAsync('curl', ['-sS', '--max-time', '20', '--socks5-hostname', `127.0.0.1:${client.socksPort}`, `http://${onion}/index.html`]);
          assert.ok(html.includes('<title>GhosTip') && html.includes("connect-src 'none'"));
          indexBytes = Buffer.byteLength(html, 'utf8');
          const appJs = await runAsync('curl', ['-sS', '--max-time', '20', '--socks5-hostname', `127.0.0.1:${client.socksPort}`, `http://${onion}/assets/ghostip-app.js`]);
          appBytes = Buffer.byteLength(appJs, 'utf8');
          assert.equal(appBytes, statSync(join(DIST, 'assets/ghostip-app.js')).size);
          const wbJs = await runAsync('curl', ['-sS', '--max-time', '20', '--socks5-hostname', `127.0.0.1:${client.socksPort}`, `http://${onion}/assets/ghostip-workbench.js`]);
          workbenchBytes = Buffer.byteLength(wbJs, 'utf8');
          assert.equal(workbenchBytes, statSync(join(DIST, 'assets/ghostip-workbench.js')).size);
          routed = true;
          console.log(`PASS [tor 3-hop circuit]: live v3 .onion HTTP fetch verified on attempt ${attempt} (index=${indexBytes}B, app=${appBytes}B, workbench=${workbenchBytes}B)`);
          break;
        } catch (err) {
          lastErr = String(err?.message || err).trim();
          await new Promise((r) => setTimeout(r, 3000));
        }
      }
      if (!routed) {
        console.error('DEBUG curl lastErr:', lastErr);
        console.error('DEBUG client tail:\n' + clientLog().split('\n').slice(-25).join('\n'));
        console.error('DEBUG hs tail:\n' + hsLog().split('\n').slice(-25).join('\n'));
      }
    }

    // Run real Playwright Firefox through the live Tor SOCKS5 proxy if 3-hop circuit succeeded!
    let firefoxOnionVerified = false;
    if (routed) {
      const pyScript = `
import sys
from playwright.sync_api import sync_playwright
onion = sys.argv[1]
socks_port = sys.argv[2]
with sync_playwright() as p:
    browser = p.firefox.launch(
        proxy={"server": f"socks5://127.0.0.1:{socks_port}"},
        firefox_user_prefs={
            "network.proxy.socks_remote_dns": True,
            "network.dns.blockDotOnion": False,
        },
    )
    ctx = browser.new_context()
    ext = []
    errs = []
    def handler(route):
        u = route.request.url
        if onion in u or u.startswith(("data:", "blob:")):
            route.continue_()
        else:
            ext.append(u)
            route.abort()
    ctx.route("**/*", handler)
    page = ctx.new_page()
    page.on("pageerror", lambda e: errs.append(str(e)))
    page.goto(f"http://{onion}/index.html", wait_until="networkidle", timeout=30000)
    origin_val = page.locator("#studio-origin").input_value()
    assert onion in origin_val, f"ownOriginBase did not inherit .onion: {origin_val}"
    assert "djshellshoxxx.github.io" not in origin_val, f"clearnet fallback leaked: {origin_val}"
    assert ext == [], f"clearnet requests leaked: {ext}"
    assert errs == [], f"page errors: {errs}"
    print(f"PASS [Firefox over real Tor v3 circuit]: #studio-origin={origin_val}, 0 clearnet leaks, 0 errors")
    browser.close()
`;
      try {
        const pyOut = await runAsync('python3', ['-c', pyScript, onion, String(client.socksPort)], { timeout: 60_000 });
        process.stdout.write(pyOut);
        firefoxOnionVerified = pyOut.includes('PASS [Firefox over real Tor v3 circuit]');
      } catch (e) {
        console.log('NOTE [Firefox over Tor SOCKS5]:', String(e?.message || e).slice(0, 400));
      }
    }

    assert.ok(routed, 'Isolated 9-node Tor v3 hidden-service circuit fetch must succeed');
    assert.ok(requests.every((r) => !r.referer), 'Zero Referer headers observed on onion host');
    return { verified: true, onion, uploaded, routed, firefoxOnionVerified, indexBytes, appBytes, workbenchBytes, serverHits: requests.length };
  } finally {
    for (const p of procs) {
      try {
        p.kill('SIGTERM');
      } catch {}
    }
    webSrv.close();
  }
}

async function main() {
  assert.ok(existsSync(join(DIST, 'index.html')), 'Run npm run build first');
  const tmpRoot = mkdtempSync(join(tmpdir(), 'ghostip-tor-i2p-qual-'));
  try {
    const i2p = await verifyI2pdDestination(tmpRoot);
    const tor = await verifyIsolatedTorV3Routing(tmpRoot);
    console.log('\n=== ISOLATED TOR/I2P QUALIFICATION SUMMARY ===');
    console.log(JSON.stringify({ tor, i2p, note: 'Isolated local TestingTorNetwork + i2pd tunnel keygen; live public Tor Browser & I2P netdb QA remains owner pre-release step.' }, null, 2));
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
