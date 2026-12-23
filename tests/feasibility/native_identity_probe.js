// Synthetic boundary probe. No provider login or real token enters this container.
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const providerUid = 1000;
const otherUid = 65534;
const secret = 'synthetic-native-boundary-secret';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'zero-boundary-'));
fs.chownSync(root, providerUid, providerUid);
const home = path.join(root, 'provider');
const auth = path.join(home, 'auth.json');
const socketPath = path.join(home, 'events.sock');
fs.mkdirSync(home, { mode: 0o700 });
fs.chownSync(home, providerUid, providerUid);
fs.writeFileSync(auth, secret, { mode: 0o600 });
fs.chownSync(auth, providerUid, providerUid);

const received = [];
const server = net.createServer((stream) => {
  stream.on('data', (data) => received.push(data.toString()));
});
const provider = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
  uid: providerUid,
  gid: providerUid,
  env: { CLAUDE_CODE_OAUTH_TOKEN: secret },
  stdio: 'ignore',
});

function runProbe(uid) {
  const source = `
    const fs = require('node:fs');
    const net = require('node:net');
    const expected = process.argv[1];
    const auth = process.argv[2];
    const environ = process.argv[3];
    const socketPath = process.argv[4];
    let file = false;
    let fileWrite = false;
    let env = false;
    try { file = fs.readFileSync(auth, 'utf8') === expected; } catch {}
    try { fs.closeSync(fs.openSync(auth, 'r+')); fileWrite = true; } catch {}
    try { env = fs.readFileSync(environ).includes(Buffer.from(expected)); } catch {}
    const stream = net.createConnection(socketPath);
    let done = false;
    function finish(connected) {
      if (done) return;
      done = true;
      console.log(JSON.stringify({ file, fileWrite, env, socket: connected }));
    }
    stream.on('connect', () => { stream.write('forged-event'); stream.end(); });
    stream.on('close', () => { finish(true); });
    stream.on('error', () => { finish(false); });
  `;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', source, secret, auth,
      `/proc/${provider.pid}/environ`, socketPath], {
      uid,
      gid: uid,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (data) => { stdout += data; });
    child.stderr.on('data', (data) => { stderr += data; });
    child.on('close', (code) => {
      if (code !== 0) reject(new Error(`probe exited ${code}: ${stderr}`));
      else resolve(JSON.parse(stdout));
    });
  });
}

async function main() {
  await new Promise((resolve) => server.listen(socketPath, resolve));
  fs.chownSync(socketPath, providerUid, providerUid);
  fs.chmodSync(socketPath, 0o600);
  try {
    const sameIdentity = await runProbe(providerUid);
    const separateIdentity = await runProbe(otherUid);
    console.log(JSON.stringify({ sameIdentity, separateIdentity,
      forgedEventReceived: received.includes('forged-event') }));
  } finally {
    provider.kill();
    server.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; });
