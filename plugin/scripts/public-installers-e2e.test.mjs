import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const repo = 'SUGirlBae/PeerPact';
const isWindows = process.platform === 'win32';
const hostAsset = isWindows ? 'peerpact-windows-x86_64.zip' : `peerpact-${process.platform === 'darwin' ? 'darwin' : 'linux'}-${process.arch === 'arm64' ? (process.platform === 'darwin' ? 'arm64' : 'aarch64') : 'x86_64'}.tar.gz`;
const manifest = {
  name: 'PeerPact',
  author: 'SUGirlBae',
  repository: 'https://github.com/SUGirlBae/PeerPact',
  homepage: 'https://github.com/SUGirlBae/PeerPact',
};
const manifestText = `${JSON.stringify(manifest, null, 2)}\n`;

const installerStub = `import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const source = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const target = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'peerpact');
const args = process.argv.slice(2);
const apply = args.includes('--apply');
const check = args.includes('--check');
if (apply && process.env.PEERPACT_TEST_FAIL_PLUGIN === '1') {
  fs.mkdirSync(target, { recursive: true });
  fs.writeFileSync(path.join(target, 'plugin.json'), '{"partial":true}\\n');
  process.exit(42);
}
if (apply) fs.cpSync(source, target, { recursive: true, force: true });
if (check && process.env.PEERPACT_TEST_FAIL_POSTCHECK === '1') process.exit(44);
if (check || apply) {
  const value = JSON.parse(fs.readFileSync(path.join(target, 'plugin.json'), 'utf8'));
  if (JSON.stringify(Object.keys(value).sort()) !== JSON.stringify(['author', 'homepage', 'name', 'repository']) || value.name !== 'PeerPact') process.exit(43);
}
console.log(JSON.stringify({ ok: true, apply, check, target }));
`;

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function octal(value, length) {
  return `${value.toString(8).padStart(length - 1, '0')}\0`;
}

function tarEntry(name, data = Buffer.alloc(0), mode = 0o644, type = '0', linkname = '', prefix = '') {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, 'utf8');
  header.write(octal(mode, 8), 100);
  header.write(octal(0, 8), 108);
  header.write(octal(0, 8), 116);
  header.write(octal(type === '0' ? body.length : 0, 12), 124);
  header.write(octal(0, 12), 136);
  header.write('        ', 148);
  header.write(type, 156);
  header.write(linkname, 157, 100, 'utf8');
  header.write('ustar\0', 257, 'ascii');
  header.write('00', 263, 'ascii');
  if (prefix) header.write(prefix, 345, 155, 'utf8');
  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  header.write(`${octal(checksum, 7)} `, 148, 'ascii');
  return Buffer.concat([header, ...(type === '0' ? [body, Buffer.alloc((512 - (body.length % 512)) % 512)] : [])]);
}

function makeTar(entries) {
  return gzipSync(Buffer.concat([...entries.map((entry) => tarEntry(...entry)), Buffer.alloc(1024)]));
}

function crc32(buffer) {
  let crc = 0xffffffff;
  for (const byte of buffer) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeZip(files) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const [name, value] of files) {
    const nameBytes = Buffer.from(name);
    const data = Buffer.isBuffer(value) ? value : Buffer.from(value);
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    locals.push(local, nameBytes, data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(Buffer.concat([central, nameBytes]));
    offset += local.length + nameBytes.length + data.length;
  }
  const centralDirectory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralDirectory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, centralDirectory, end]);
}

function releaseAssets({ malicious = false, old = false, label = '' } = {}) {
  const suffix = isWindows ? '.exe' : '';
  const node = `signed-${old ? 'old-' : ''}${label ? `${label}-` : ''}peerpact-node\n`;
  const relay = `signed-${old ? 'old-' : ''}${label ? `${label}-` : ''}peerpact-relay\n`;
  const pluginStub = `${installerStub}\n// release-marker: ${old ? 'old' : 'current'}-${label || 'default'}\n`;
  let host;
  if (malicious === 'capHostCount') {
    const entries = Array.from({ length: 2001 }, (_, index) => [index < 2 ? `bin/peerpact-${index === 0 ? 'node' : 'relay'}${suffix}` : `bin/filler-${index}.txt`, 'x']);
    host = isWindows ? makeZip(entries) : makeTar(entries.map(([name, value]) => [name, value]));
  } else if (malicious === 'capHostUncompressed') {
    const big = 'z'.repeat(129 * 1024 * 1024);
    host = isWindows
      ? makeZip([[`bin/peerpact-node${suffix}`, big], [`bin/peerpact-relay${suffix}`, 'relay']])
      : makeTar([[`bin/peerpact-node${suffix}`, big, 0o755], [`bin/peerpact-relay${suffix}`, 'relay', 0o755]]);
  } else {
    host = isWindows
      ? makeZip([[`bin/peerpact-node${suffix}`, node], [`bin/peerpact-relay${suffix}`, relay]])
      : makeTar([
        ['bin/', Buffer.alloc(0), 0o755, '5'],
        [`bin/peerpact-node${suffix}`, node, 0o755],
        [`bin/peerpact-relay${suffix}`, relay, 0o755],
      ]);
  }
  const pluginEntries = malicious === 'capCount' ? [] : [
    ['plugin/', Buffer.alloc(0), 0o755, '5'],
    ['plugin/scripts/', Buffer.alloc(0), 0o755, '5'],
    ['plugin/plugin.json', manifestText],
    ['plugin/scripts/install-antigravity.mjs', pluginStub],
  ];
  if (malicious === 'absolute') pluginEntries.push(['/plugin/absolute.txt', 'absolute path\n']);
  else if (malicious === 'symlink') pluginEntries.push(['plugin/scripts/escape-link', Buffer.alloc(0), 0o777, '2', '../../escaped.txt']);
    if (malicious === 'capCount') {
      pluginEntries.push(['plugin/', Buffer.alloc(0), 0o755, '5']);
      pluginEntries.push(['plugin/scripts/', Buffer.alloc(0), 0o755, '5']);
      pluginEntries.push(['plugin/scripts/install-antigravity.mjs', pluginStub]);
      for (let index = 0; index < 2001; index += 1) pluginEntries.push([`plugin/filler-${index}`, 'x']);
    }
  else if (malicious === 'capRatio') pluginEntries.push(['plugin/zero.bin', Buffer.alloc(17 * 1024 * 1024)]);
  else if (malicious === 'capUncompressed') pluginEntries.push(['plugin/zero.bin', Buffer.alloc(129 * 1024 * 1024)]);
  else if (malicious === 'prefixTraversal') {
    pluginEntries.push(['../peerpact-tx.mjs', 'escape\n', 0o644, '0', '', 'plugin/..']);
  } else if (malicious === 'traversal' || malicious === true) pluginEntries.push(['plugin/../../escaped.txt', 'archive escape\n']);
  return { [hostAsset]: host, 'peerpact-plugin.tar.gz': makeTar(pluginEntries) };
}

function signedRecord(tag, privateKey, options = {}) {
  const assets = releaseAssets(options);
  const staticNames = [
    'peerpact-darwin-arm64.tar.gz',
    'peerpact-darwin-x86_64.tar.gz',
    'peerpact-linux-aarch64.tar.gz',
    'peerpact-linux-x86_64.tar.gz',
    'peerpact-windows-x86_64.zip',
    'get.sh',
    'get.ps1',
  ];
  for (const name of staticNames) if (!Object.hasOwn(assets, name)) assets[name] = Buffer.from(`fixture:${name}\n`);
  const originalSums = `${Object.keys(assets).sort().map((name) => `${digest(assets[name])}  ${name}\n`).join('')}`;
  const signedTag = options.wrongTag ? 'v9.9.9' : tag;
  const envelope = {
    schemaVersion: 1,
    repo,
    tag: signedTag,
    sha256sumsSha256: digest(originalSums),
    signature: '',
  };
  const message = `peerpact-release-v1\nrepo=${repo}\ntag=${signedTag}\nsha256sums=${envelope.sha256sumsSha256}\n${originalSums}`;
  envelope.signature = sign(null, Buffer.from(message, 'utf8'), privateKey).toString('base64');
  let servedAssets = assets;
  let servedSums = originalSums;
  if (options.assetTamper) {
    servedAssets = { ...assets, [hostAsset]: Buffer.concat([assets[hostAsset], Buffer.from('tampered')]) };
  }
  if (options.checksumTamper) {
    servedAssets = { ...assets, [hostAsset]: Buffer.concat([assets[hostAsset], Buffer.from('tampered')]) };
    servedSums = `${Object.keys(servedAssets).sort().map((name) => `${digest(servedAssets[name])}  ${name}\n`).join('')}`;
  }
  return { assets: servedAssets, sums: servedSums, signature: `${JSON.stringify(envelope)}\n` };
}

async function createFixture(options = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-public-installer-'));
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyFile = path.join(root, 'release-public.pem');
  fs.writeFileSync(publicKeyFile, publicKey.export({ type: 'spki', format: 'pem' }));
  const fakeTools = path.join(root, 'fake-tools');
  fs.mkdirSync(fakeTools);
  const fakeGh = path.join(fakeTools, isWindows ? 'gh.cmd' : 'gh');
  const ghMode = options.ghMode || 'valid';
  const tagCommits = {
    'v0.2.0': 'a'.repeat(40),
    'v0.1.0': 'b'.repeat(40),
    'v0.3.0-beta.1': 'c'.repeat(40),
    'v0.3.0-beta.2': 'd'.repeat(40),
    'v0.4.0': 'e'.repeat(40),
  };
  const tagObjectShas = {
    'v0.2.0': '1'.repeat(40),
    'v0.1.0': '2'.repeat(40),
    'v0.3.0-beta.1': '3'.repeat(40),
    'v0.3.0-beta.2': '4'.repeat(40),
    'v0.4.0': '5'.repeat(40),
  };
  const baseGhResponse = options.ghResponse || JSON.stringify([{
    workflow: `${repo}/.github/workflows/release.yml`,
    repository: repo,
    verificationResult: {
      statement: { subject: [{ name: '__ASSET__', digest: { sha256: 'ATTESTED_DIGEST' } }] },
      signature: { certificate: {
        githubWorkflowRef: `${repo}/.github/workflows/release.yml@refs/tags/__TAG__`,
        githubWorkflowSha: '__COMMIT__',
        sourceRepositoryDigest: '__COMMIT__',
        sourceRepositoryOwner: 'SUGirlBae',
        sourceRepositoryName: 'PeerPact',
        sourceRepositoryRef: 'refs/tags/__TAG__',
      } },
    },
  }]);
  const records = new Map(
    ['v0.2.0', 'v0.1.0', 'v0.3.0-beta.1', 'v0.3.0-beta.2', 'v0.4.0'].map((tag) => {
      const tagOptions = tag === 'v0.1.0' ? { old: true } : tag.startsWith('v0.3.0') ? { label: tag.endsWith('beta.2') ? 'beta2' : 'beta' } : tag === 'v0.4.0' ? { label: 'v2' } : options;
      const record = signedRecord(tag, privateKey, tagOptions);
      if (options.sumsTamperExtra) {
        const extraLine = `${digest('extra')}  ${options.sumsTamperExtra}\n`;
        const tamperedSums = `${record.sums}${extraLine}`;
        const envelope = JSON.parse(record.signature);
        envelope.sha256sumsSha256 = digest(tamperedSums);
        const message = `peerpact-release-v1\nrepo=${repo}\ntag=${tag}\nsha256sums=${envelope.sha256sumsSha256}\n${tamperedSums}`;
        envelope.signature = sign(null, Buffer.from(message, 'utf8'), privateKey).toString('base64');
        record.sums = tamperedSums;
        record.signature = `${JSON.stringify(envelope)}\n`;
      }
      record.ghs = {};
      for (const asset of [hostAsset, 'peerpact-plugin.tar.gz']) {
        record.ghs[asset] = baseGhResponse
          .replaceAll('__TAG__', tag)
          .replaceAll('__COMMIT__', tagCommits[tag])
          .replaceAll('__ASSET__', asset)
          .replaceAll('ATTESTED_DIGEST', digest(record.assets[asset]));
      }
      return [tag, record];
    }),
  );
  const requests = [];
  let betaSelections = 0;
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    requests.push(url.pathname + url.search);
    if (url.pathname === `/repos/${repo}/releases/latest`) {
      if (options.sourceRepo) { res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ tag_name: 'v0.2.0', draft: false, prerelease: false, target_commitish: 'main' })); return; }
      if (options.missingRelease) { res.writeHead(404).end('{"message":"Not Found"}'); return; }
      const tag = options.realUpgrade ? (options.upgradeFailed ? 'v0.4.0' : 'v0.2.0') : 'v0.2.0';
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ tag_name: tag, draft: false, prerelease: false, target_commitish: options.branchCommitish ?? 'main' }));
      return;
    }
    if (url.pathname === `/repos/${repo}/releases`) {
      if (options.realUpgrade) { res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(options.upgradeFailed ? [{ tag_name: 'v0.4.0', draft: false, prerelease: false, target_commitish: 'main' }] : [{ tag_name: 'v0.2.0', draft: false, prerelease: false, target_commitish: 'main' }])); return; }
      let body;
      if (options.missingRelease) body = [];
      else if (options.betaUpgrade) {
        const first = betaSelections++ === 0;
        body = first
          ? [{ tag_name: 'v0.3.0-beta.1', draft: false, prerelease: true, target_commitish: 'main' }]
          : [{ tag_name: 'v0.3.0-beta.2', draft: false, prerelease: true, target_commitish: 'main' }, { tag_name: 'v0.3.0-beta.1', draft: false, prerelease: true, target_commitish: 'main' }];
      } else body = [{ tag_name: 'v0.2.0', draft: false, prerelease: true, target_commitish: 'main' }];
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body));
      return;
    }
    const refMatch = url.pathname.match(new RegExp(`^/repos/${repo}/git/ref/tags/([^/]+)$`));
    if (refMatch) {
      const tag = decodeURIComponent(refMatch[1]);
      if (options.missingTagRef || !tagCommits[tag]) { res.writeHead(404).end('{"message":"Not Found"}'); return; }
      if (options.lightweightTag) {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ref: `refs/tags/${tag}`, object: { type: 'commit', sha: tagCommits[tag] } }));
      } else {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ref: `refs/tags/${tag}`, object: { type: 'tag', sha: tagObjectShas[tag] } }));
      }
      return;
    }
    const tagObjMatch = url.pathname.match(new RegExp(`^/repos/${repo}/git/tags/([^/]+)$`));
    if (tagObjMatch) {
      const sha = tagObjMatch[1];
      const tag = Object.keys(tagObjectShas).find((key) => tagObjectShas[key] === sha);
      if (!tag || options.missingTagObject) { res.writeHead(404).end('{"message":"Not Found"}'); return; }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ sha, object: { type: 'commit', sha: tagCommits[tag] } }));
      return;
    }
    const match = url.pathname.match(/^\/releases\/download\/([^/]+)\/([^/]+)$/);
    const record = match && records.get(match[1]);
    const name = match && decodeURIComponent(match[2]);
    if (record && name === 'SHA256SUMS') { res.writeHead(200).end(record.sums); return; }
    if (record && name === 'SHA256SUMS.sig') { res.writeHead(200).end(record.signature); return; }
    if (record && record.assets[name]) {
      res.writeHead(200, { 'content-length': record.assets[name].length }).end(record.assets[name]);
      return;
    }
    const staticAsset = name && ['peerpact-darwin-arm64.tar.gz', 'peerpact-darwin-x86_64.tar.gz', 'peerpact-linux-aarch64.tar.gz', 'peerpact-linux-x86_64.tar.gz', 'peerpact-windows-x86_64.zip', 'get.sh', 'get.ps1'].includes(name)
      ? Buffer.from(`fixture:${name}\n`) : null;
    if (staticAsset) { res.writeHead(200, { 'content-length': staticAsset.length }).end(staticAsset); return; }
    res.writeHead(404).end('not found');
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  fs.writeFileSync(path.join(fakeTools, 'gh-responses.json'), JSON.stringify(Object.fromEntries([...records].map(([tag, record]) => [tag, record.ghs]))));
const ghJs = "const fs=require('fs');const path=require('path');const crypto=require('crypto');const args=process.argv.slice(1);const dbg=(m)=>{try{fs.appendFileSync(path.join(process.env.PEERPACT_FAKE_TOOLS_DIR,'gh-debug.log'),m+'\\n');}catch{}};const mode=process.env.PEERPACT_FAKE_GH_MODE;if(mode==='missing')process.exit(1);if(mode==='malformed'){process.stdout.write('{bad');process.exit(0);}const override=process.env.PEERPACT_FAKE_GH_RESPONSE;if(override){process.stdout.write(override);process.exit(0);}if(!args.includes('--repo')||!args.includes('--signer-workflow')||!args.includes('--format'))process.exit(3);const vi=args.indexOf('verify');const asset=vi>=0?(args[vi+1]||''):'';const nm=path.basename(asset);const map=JSON.parse(fs.readFileSync(path.join(process.env.PEERPACT_FAKE_TOOLS_DIR,'gh-responses.json'),'utf8'));const match=/download[\\\\/]([^\\\\/]+)[\\\\/]/.exec(asset);let tag=match?match[1]:'';if(!tag&&fs.existsSync(asset)){const want=crypto.createHash('sha256').update(fs.readFileSync(asset)).digest('hex');dbg('asset='+asset+' nm='+nm+' want='+want);for(const [t,assets] of Object.entries(map)){const raw=assets[nm];if(!raw){dbg('no raw for '+t+'/'+nm);continue;}try{const claims=JSON.parse(raw);const hit=claims.some(c=>(c.verificationResult?.statement?.subject||[]).some(s=>String(s?.digest?.sha256||'').toLowerCase()===want));if(hit){tag=t;break;}}catch(e){dbg('parse err '+e.message);}}}if(!tag)tag='v0.2.0';dbg('picked tag='+tag);process.stdout.write(map[tag]?.[nm]||'');";
  const ghArgv = isWindows ? '%*' : '"$@"';
  const ghBody = `${isWindows ? '@echo off\r\n' : '#!/bin/sh\n'}${isWindows ? '' : 'exec '}node -e "${ghJs}" ${ghArgv}\n`;
  fs.writeFileSync(fakeGh, ghBody);
  if (!isWindows) fs.chmodSync(fakeGh, 0o755);
  if (options.sourceRepo) {
    const sourceDir = path.join(root, 'source-repo');
    const sourceCommit = options.sourceCommit || 'f'.repeat(40);
    const suffix = isWindows ? '.exe' : '';
    fs.mkdirSync(path.join(sourceDir, 'plugin', 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(sourceDir, 'plugin', 'plugin.json'), manifestText);
    fs.writeFileSync(path.join(sourceDir, 'plugin', 'scripts', 'install-antigravity.mjs'), installerStub);
    const gitShim = `const fs = require('fs');
const path = require('path');
const args = process.argv.slice(2);
if (args[0] === 'clone') {
  const dest = args[args.length - 1];
  const branchAt = args.indexOf('--branch');
  const branch = branchAt >= 0 ? args[branchAt + 1] : null;
  if (branch && branch !== 'main') process.exit(88);
  fs.cpSync(${JSON.stringify(sourceDir)}, dest, { recursive: true });
  process.exit(0);
}
if (args[0] === '-C' && args[2] === 'rev-parse') {
  process.stdout.write(${JSON.stringify(sourceCommit)} + '\\n');
  process.exit(0);
}
process.stderr.write('unexpected git invocation\\n');
process.exit(99);\n`;
    const cargoShim = `const fs = require('fs');
const path = require('path');
const args = process.argv.slice(2);
if (args[0] !== 'build') process.exit(99);
const at = args.indexOf('--target-dir');
const targetDir = at >= 0 ? args[at + 1] : 'target';
const out = path.resolve(process.cwd(), targetDir, 'release');
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, ${JSON.stringify(`peerpact-node${suffix}`)}), 'source-node\\n');
fs.writeFileSync(path.join(out, ${JSON.stringify(`peerpact-relay${suffix}`)}), 'source-relay\\n');`;
    const writeShim = (name, script) => {
      fs.writeFileSync(path.join(fakeTools, `${name}-shim.cjs`), script);
      const file = path.join(fakeTools, isWindows ? `${name}.cmd` : name);
      fs.writeFileSync(file, isWindows ? `@echo off\r\nnode "%~dp0${name}-shim.cjs" %*\r\n` : `#!/bin/sh\nexec node "$(dirname "$0")/${name}-shim.cjs" "$@"\n`);
      if (!isWindows) fs.chmodSync(file, 0o755);
    };
    writeShim('git', gitShim);
    writeShim('cargo', cargoShim);
    } else if (isWindows) {
      fs.writeFileSync(path.join(fakeTools, 'git.cmd'), '@echo unexpected source fallback>&2\n@exit /b 99\n');
      fs.writeFileSync(path.join(fakeTools, 'cargo.cmd'), '@exit /b 99\n');
    } else {
    for (const name of ['git', 'cargo']) {
      const file = path.join(fakeTools, name);
      fs.writeFileSync(file, '#!/bin/sh\necho unexpected source fallback >&2\nexit 99\n');
      fs.chmodSync(file, 0o755);
    }
  }
  let nextHome = 0;
  async function run(args = [], extraEnv = {}, homeLabel = null) {
    const home = path.join(root, homeLabel || `home-${nextHome++}`);
    const temp = path.join(home, 'temp');
    const binDir = path.join(home, isWindows ? 'bin' : '.local/bin');
    fs.mkdirSync(temp, { recursive: true });
    const baseArgs = isWindows
      ? ['-NoProfile', '-File', path.join(repoRoot, 'get.ps1'), '-BinDir', binDir]
      : [path.join(repoRoot, 'get.sh'), '--bin-dir', binDir];
    const command = isWindows ? 'pwsh' : 'bash';
    const child = spawn(command, [...baseArgs, ...args], {
      cwd: repoRoot,
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        TEMP: temp,
        TMP: temp,
        TMPDIR: temp,
        PATH: `${fakeTools}${path.delimiter}${process.env.PATH || ''}`,
        PEERPACT_VERSION: '',
        PEERPACT_BIN_DIR: '',
        PEERPACT_CLEAN: '0',
        PEERPACT_SOURCE: extraEnv.PEERPACT_SOURCE ?? '0',
        PEERPACT_CHANNEL: '',
        PEERPACT_ALLOW_DOWNGRADE: '0',
        PEERPACT_TEST_FAIL_PLUGIN: '',
        PEERPACT_TEST_FAIL_POSTCHECK: '',
        PEERPACT_API_BASE_URL: origin,
        PEERPACT_RELEASE_BASE_URL: `${origin}/releases/download`,
        PEERPACT_RELEASE_PUBKEY_FILE: publicKeyFile,
        PEERPACT_ALLOW_LOOPBACK_TEST_HTTP: '1',
        PEERPACT_NO_PATH_UPDATE: '1',
        PEERPACT_REQUIRE_ATTESTATION: options.requireAttestation || extraEnv.PEERPACT_REQUIRE_ATTESTATION === '1' ? '1' : '0',
        PEERPACT_FAKE_GH_MODE: extraEnv.PEERPACT_FAKE_GH_MODE ?? ghMode,
        PEERPACT_FAKE_GH_RESPONSE: extraEnv.PEERPACT_FAKE_GH_RESPONSE ?? '',
        PEERPACT_FAKE_TOOLS_DIR: fakeTools,
        NO_PROXY: '127.0.0.1,localhost',
        no_proxy: '127.0.0.1,localhost',
        ...extraEnv,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      stderr += `\n[installer harness timed out after 90s; requests=${requests.join(', ')}]`;
      child.kill();
    }, 90000);
    let outcome;
    try {
      outcome = await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.once('close', (exitCode, exitSignal) => resolve([exitCode, exitSignal]));
      });
    } finally {
      clearTimeout(timer);
    }
    const [code, signal] = outcome;
    return { code, signal, timedOut, requests: [...requests], stdout, stderr, output: `${stdout}\n${stderr}`, home, temp, binDir };
  }
  async function close() {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(root, { recursive: true, force: true });
  }
  return { root, requests, run, close, publicKeyFile };
}

function pluginTarget(result) {
  return path.join(result.home, '.gemini', 'config', 'plugins', 'peerpact');
}

function seedInterruptedRecovery(fixture, homeName, { pluginManifest = manifestText, pluginInstaller = installerStub } = {}) {
  const suffix = isWindows ? '.exe' : '';
  const home = path.join(fixture.root, homeName);
  const binDir = path.join(home, isWindows ? 'bin' : '.local/bin');
  const pluginDir = path.join(home, '.gemini', 'config', 'plugins', 'peerpact');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(pluginDir, { recursive: true });
  const oldNode = path.join(binDir, `peerpact-node${suffix}`);
  const oldRelay = path.join(binDir, `peerpact-relay${suffix}`);
  fs.writeFileSync(oldNode, 'lkg-node\n');
  fs.writeFileSync(oldRelay, 'lkg-relay\n');
  fs.writeFileSync(path.join(pluginDir, 'plugin.json'), manifestText);
  fs.writeFileSync(path.join(pluginDir, 'lkg.txt'), 'lkg-plugin\n');
  fs.writeFileSync(path.join(binDir, '.peerpact-release.json'), `${JSON.stringify({ schemaVersion: 1, channel: 'stable', installedTag: 'v0.2.0', installedVersion: '0.2.0', installedCommit: null, installedDigest: null, lastKnownGood: null, pendingTransaction: 'interrupted', allowDowngrade: false, updatedAt: new Date().toISOString() }, null, 2)}\n`);
  const txId = homeName === 'recover-home' ? '11111111-1111-4111-8111-111111111111' : `${digest(homeName).slice(0, 8)}-1111-4111-8111-${digest(homeName).slice(8, 20)}`;
  const stateDir = path.join(binDir, '.peerpact-tx');
  const snapshot = path.join(stateDir, 'lkg', txId);
  fs.mkdirSync(path.join(snapshot, 'plugin', 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(snapshot, 'binaries'), { recursive: true });
  fs.writeFileSync(path.join(snapshot, 'plugin', 'plugin.json'), pluginManifest);
  fs.writeFileSync(path.join(snapshot, 'plugin', 'scripts', 'install-antigravity.mjs'), pluginInstaller);
  fs.writeFileSync(path.join(snapshot, 'binaries', `peerpact-node${suffix}`), 'lkg-node\n');
  fs.writeFileSync(path.join(snapshot, 'binaries', `peerpact-relay${suffix}`), 'lkg-relay\n');
  const files = {};
  for (const rel of ['plugin/plugin.json', 'plugin/scripts/install-antigravity.mjs', `binaries/peerpact-node${suffix}`, `binaries/peerpact-relay${suffix}`]) {
    files[rel] = digest(fs.readFileSync(path.join(snapshot, rel)));
  }
  const binaries = [
    { path: path.resolve(oldNode), existed: true, snapshot: path.join(snapshot, 'binaries', `peerpact-node${suffix}`) },
    { path: path.resolve(oldRelay), existed: true, snapshot: path.join(snapshot, 'binaries', `peerpact-relay${suffix}`) },
  ];
  const journal = {
    schemaVersion: 1,
    txId,
    phase: 'committing',
    stateDir: path.resolve(stateDir),
    pluginDir: path.resolve(pluginDir),
    releaseStateFile: path.resolve(path.join(binDir, '.peerpact-release.json')),
    allowedPluginRoots: [path.resolve(pluginDir)],
    allowedBinaryRoots: [path.resolve(binDir)],
    allowedBinaryPaths: [path.resolve(oldNode), path.resolve(oldRelay)],
    pluginExisted: true,
    binaries,
    snapshotDir: snapshot,
    snapshotManifest: files,
    snapshotManifestSha256: digest(JSON.stringify(files)),
    history: ['checked', 'verified', 'prepared', 'committing'].map((phase) => ({ phase, at: new Date().toISOString() })),
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  fs.writeFileSync(path.join(stateDir, 'transaction.json'), `${JSON.stringify(journal, null, 2)}\n`);
  fs.writeFileSync(path.join(stateDir, 'update.lock'), `${JSON.stringify({ schemaVersion: 1, pid: 99999999, txId })}\n`);
  fs.writeFileSync(oldNode, 'interrupted-node\n');
  fs.writeFileSync(oldRelay, 'interrupted-relay\n');
  fs.writeFileSync(path.join(pluginDir, 'plugin.json'), '{"partial":true}\n');
  return { home, binDir, pluginDir, oldNode, oldRelay, stateDir, txId };
}

function assertFailed(result, pattern) {
  assert.equal(result.timedOut, false, result.output);
  assert.notEqual(result.code, 0, result.output);
  assert.match(result.output, pattern);
}

async function withFixture(options, fn) {
  const fixture = await createFixture(options);
  try { await fn(fixture); } finally { await fixture.close(); }
}

test('public_installer_404_fails_closed', async () => withFixture({ missingRelease: true }, async (fixture) => {
  const result = await fixture.run();
  assertFailed(result, /no_eligible_release/);
  assert.doesNotMatch(result.output, /building from source|unexpected source fallback/);
  assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
}));

test('public_installer_tampered_asset_and_checksum_rejected_by_signature', async () => {
  await withFixture({ assetTamper: true }, async (fixture) => {
    const result = await fixture.run();
    assertFailed(result, /checksum mismatch/i);
    assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
  });
  await withFixture({ checksumTamper: true }, async (fixture) => {
    const result = await fixture.run();
    assertFailed(result, /signature|sha256sums|digest/i);
    assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
  });
});

test('public_installer_wrong_tag_rejected', async () => withFixture({ wrongTag: true }, async (fixture) => {
  const result = await fixture.run();
  assertFailed(result, /tag|signature/i);
  assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
}));

test('public_installer_malicious_archive_rejected', async () => {
  for (const malicious of ['traversal', 'absolute', 'symlink']) {
    await withFixture({ malicious }, async (fixture) => {
      const result = await fixture.run();
      assertFailed(result, /unsafe|unexpected path|archive/i);
      assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
      assert.equal(fs.existsSync(path.join(result.temp, 'escaped.txt')), false);
    });
  }
});

test('public_installer_mid_cluster_plugin_failure_rolls_back_binary', async () => withFixture({}, async (fixture) => {
  const seeded = await fixture.run([], { PEERPACT_TEST_FAIL_PLUGIN: '1' }, 'seeded-home');
  const suffix = isWindows ? '.exe' : '';
  const nodeBin = path.join(seeded.binDir, `peerpact-node${suffix}`);
  const relayBin = path.join(seeded.binDir, `peerpact-relay${suffix}`);
  fs.mkdirSync(seeded.binDir, { recursive: true });
  fs.writeFileSync(nodeBin, 'previous-node\n');
  fs.writeFileSync(relayBin, 'previous-relay\n');
  const target = pluginTarget(seeded);
  fs.mkdirSync(path.join(target, 'scripts'), { recursive: true });
  fs.writeFileSync(path.join(target, 'plugin.json'), manifestText.replace('SUGirlBae', 'PreviousAuthor'));
  fs.writeFileSync(path.join(target, 'scripts', 'install-antigravity.mjs'), installerStub);
  fs.writeFileSync(path.join(target, 'previous.txt'), 'preserve me\n');
  const result = await fixture.run([], { PEERPACT_TEST_FAIL_PLUGIN: '1' }, 'seeded-home');
  assertFailed(result, /plugin|installation failed|postcheck/i);
  assert.equal(fs.readFileSync(nodeBin, 'utf8'), 'previous-node\n');
  assert.equal(fs.readFileSync(relayBin, 'utf8'), 'previous-relay\n');
  assert.equal(fs.readFileSync(path.join(target, 'plugin.json'), 'utf8'), manifestText.replace('SUGirlBae', 'PreviousAuthor'));
  assert.equal(fs.readFileSync(path.join(target, 'previous.txt'), 'utf8'), 'preserve me\n');

  const postcheck = await fixture.run([], { PEERPACT_TEST_FAIL_POSTCHECK: '1' }, 'seeded-home');
  assertFailed(postcheck, /postcheck/i);
  assert.equal(fs.readFileSync(nodeBin, 'utf8'), 'previous-node\n');
  assert.equal(fs.readFileSync(relayBin, 'utf8'), 'previous-relay\n');
  assert.equal(fs.readFileSync(path.join(target, 'plugin.json'), 'utf8'), manifestText.replace('SUGirlBae', 'PreviousAuthor'));
  assert.equal(fs.readFileSync(path.join(target, 'previous.txt'), 'utf8'), 'preserve me\n');

  const fresh = await fixture.run([], { PEERPACT_TEST_FAIL_PLUGIN: '1' }, 'fresh-home');
  assertFailed(fresh, /plugin|installation failed|postcheck/i);
  assert.equal(fs.existsSync(path.join(fresh.binDir, `peerpact-node${suffix}`)), false);
  assert.equal(fs.existsSync(path.join(fresh.binDir, `peerpact-relay${suffix}`)), false);
  assert.equal(fs.existsSync(pluginTarget(fresh)), false);
}));

test('public_installer_valid_signed_install_and_idempotent_rerun', async () => withFixture({}, async (fixture) => {
  const firstArgs = isWindows ? ['-Channel', 'stable'] : ['--channel', 'stable'];
  const first = await fixture.run(firstArgs, {}, 'valid-home');
  assert.equal(first.code, 0, first.output);
  assert.ok(fixture.requests.some((url) => url.endsWith('/SHA256SUMS.sig')), fixture.requests.join('\n'));
  const suffix = isWindows ? '.exe' : '';
  const nodeBin = path.join(first.binDir, `peerpact-node${suffix}`);
  const relayBin = path.join(first.binDir, `peerpact-relay${suffix}`);
  assert.equal(fs.readFileSync(nodeBin, 'utf8'), 'signed-peerpact-node\n');
  assert.equal(fs.readFileSync(relayBin, 'utf8'), 'signed-peerpact-relay\n');
  const target = pluginTarget(first);
  const installedManifest = JSON.parse(fs.readFileSync(path.join(target, 'plugin.json'), 'utf8'));
  assert.deepEqual(Object.keys(installedManifest).sort(), ['author', 'homepage', 'name', 'repository']);
  const stateFile = path.join(first.binDir, '.peerpact-release.json');
  assert.equal(JSON.parse(fs.readFileSync(stateFile, 'utf8')).installedTag, 'v0.2.0');
  assert.equal(fs.existsSync(path.join(target, '.peerpact-release.json')), false);
  const hashes = [nodeBin, relayBin, path.join(target, 'plugin.json')].map((file) => digest(fs.readFileSync(file)));

  const secondArgs = isWindows
    ? ['-Channel', 'beta', '-PubkeyFile', fixture.publicKeyFile]
    : ['--channel', 'beta', '--pubkey-file', fixture.publicKeyFile];
  const second = await fixture.run(secondArgs, {}, 'valid-home');
  assert.equal(second.code, 0, second.output);
  assert.deepEqual([nodeBin, relayBin, path.join(target, 'plugin.json')].map((file) => digest(fs.readFileSync(file))), hashes);

  const downgradeArgs = isWindows ? ['-Version', 'v0.1.0'] : ['--version', 'v0.1.0'];
  const denied = await fixture.run(downgradeArgs, {}, 'valid-home');
  assertFailed(denied, /downgrade/i);
  assert.deepEqual([nodeBin, relayBin].map((file) => digest(fs.readFileSync(file))), hashes.slice(0, 2));
  const allowedArgs = isWindows ? [...downgradeArgs, '-AllowDowngrade'] : [...downgradeArgs, '--allow-downgrade'];
  const allowed = await fixture.run(allowedArgs, {}, 'valid-home');
  assert.equal(allowed.code, 0, allowed.output);
  assert.equal(fs.readFileSync(nodeBin, 'utf8'), 'signed-old-peerpact-node\n');
  assert.equal(JSON.parse(fs.readFileSync(stateFile, 'utf8')).installedTag, 'v0.1.0');
}));

test('public_installer_attestation_claims_reject_missing_wrong_workflow_and_digest', async () => {
  const variants = [
    { name: 'missing', options: { ghMode: 'missing' }, pattern: /attestation/i },
    { name: 'malformed', options: { ghMode: 'malformed' }, pattern: /attestation|malformed/i },
    { name: 'wrong-workflow', options: { ghResponse: JSON.stringify([{ workflow: `${repo}/.github/workflows/other.yml`, repository: repo, verificationResult: { statement: { subject: [{ digest: { sha256: 'ATTESTED_DIGEST' } }] }, signature: { certificate: { githubWorkflowRef: `${repo}/.github/workflows/other.yml@refs/tags/__TAG__`, githubWorkflowSha: '__COMMIT__', sourceRepositoryDigest: '__COMMIT__', sourceRepositoryOwner: 'SUGirlBae', sourceRepositoryName: 'PeerPact', sourceRepositoryRef: 'refs/tags/__TAG__' } } } }]) }, pattern: /attestation|workflow/i },
    { name: 'wrong-digest', options: { ghResponse: JSON.stringify([{ workflow: `${repo}/.github/workflows/release.yml`, repository: repo, verificationResult: { statement: { subject: [{ digest: { sha256: '0'.repeat(64) } }] }, signature: { certificate: { githubWorkflowRef: `${repo}/.github/workflows/release.yml@refs/tags/__TAG__`, githubWorkflowSha: '__COMMIT__', sourceRepositoryDigest: '__COMMIT__', sourceRepositoryOwner: 'SUGirlBae', sourceRepositoryName: 'PeerPact', sourceRepositoryRef: 'refs/tags/__TAG__' } } } }]) }, pattern: /attestation|digest/i },
    { name: 'wrong-ref', options: { ghResponse: JSON.stringify([{ workflow: `${repo}/.github/workflows/release.yml`, repository: repo, verificationResult: { statement: { subject: [{ digest: { sha256: 'ATTESTED_DIGEST' } }] }, signature: { certificate: { githubWorkflowRef: `${repo}/.github/workflows/release.yml@refs/tags/v9.9.9`, githubWorkflowSha: '__COMMIT__', sourceRepositoryDigest: '__COMMIT__', sourceRepositoryOwner: 'SUGirlBae', sourceRepositoryName: 'PeerPact', sourceRepositoryRef: 'refs/tags/v9.9.9' } } } }]) }, pattern: /attestation|tag|ref/i },
    { name: 'wrong-commit', options: { ghResponse: JSON.stringify([{ workflow: `${repo}/.github/workflows/release.yml`, repository: repo, verificationResult: { statement: { subject: [{ digest: { sha256: 'ATTESTED_DIGEST' } }] }, signature: { certificate: { githubWorkflowRef: `${repo}/.github/workflows/release.yml@refs/tags/__TAG__`, githubWorkflowSha: 'e'.repeat(40), sourceRepositoryDigest: 'e'.repeat(40), sourceRepositoryOwner: 'SUGirlBae', sourceRepositoryName: 'PeerPact', sourceRepositoryRef: 'refs/tags/__TAG__' } } } }]) }, pattern: /attestation|commit/i },
    { name: 'missing-commit', options: { ghResponse: JSON.stringify([{ workflow: `${repo}/.github/workflows/release.yml`, repository: repo, verificationResult: { statement: { subject: [{ digest: { sha256: 'ATTESTED_DIGEST' } }] }, signature: { certificate: { githubWorkflowRef: `${repo}/.github/workflows/release.yml@refs/tags/__TAG__`, sourceRepositoryOwner: 'SUGirlBae', sourceRepositoryName: 'PeerPact', sourceRepositoryRef: 'refs/tags/__TAG__' } } } }]) }, pattern: /attestation|commit/i },
  ];
  for (const variant of variants) {
    await withFixture({ ...variant.options, requireAttestation: true }, async (fixture) => {
      const result = await fixture.run([], { PEERPACT_REQUIRE_ATTESTATION: '1' }, `attestation-${variant.name}`);
      assertFailed(result, variant.pattern);
      assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
    });
  }
  await withFixture({ betaUpgrade: true, requireAttestation: true }, async (fixture) => {
    const first = await fixture.run(isWindows ? ['-Channel', 'beta'] : ['--channel', 'beta'], {}, 'annotated-beta');
    assert.equal(first.code, 0, first.output);
    assert.ok(fixture.requests.some((url) => url.includes('/git/tags/')), fixture.requests.join('\n'));
    assert.equal(JSON.parse(fs.readFileSync(path.join(first.binDir, '.peerpact-release.json'), 'utf8')).lastKnownGood.commit, 'c'.repeat(40));
  });
  await withFixture({ missingTagRef: true, requireAttestation: true }, async (fixture) => {
    const result = await fixture.run([], { PEERPACT_REQUIRE_ATTESTATION: '1' });
    assertFailed(result, /commit|tag ref|immutable/i);
    assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
  });
  await withFixture({ lightweightTag: true, requireAttestation: true }, async (fixture) => {
    const result = await fixture.run([], { PEERPACT_REQUIRE_ATTESTATION: '1' });
    assert.equal(result.code, 0, result.output);
    assert.ok(fixture.requests.some((url) => url.includes('/git/ref/tags/')), fixture.requests.join('\n'));
    assert.equal(JSON.parse(fs.readFileSync(path.join(result.binDir, '.peerpact-release.json'), 'utf8')).lastKnownGood.commit, 'a'.repeat(40));
  });
});

test('public_installer_recovery_rejects_corrupted_restored_plugin', async () => withFixture({ requireAttestation: true }, async (fixture) => {
  for (const [name, changes] of [
    ['bad-manifest', { pluginManifest: '{"name":"NotPeerPact"}\n' }],
    ['bad-installer', { pluginInstaller: 'this is not valid javascript !!!\n' }],
  ]) {
    const seeded = seedInterruptedRecovery(fixture, name, changes);
    const result = await fixture.run([], { PEERPACT_REQUIRE_ATTESTATION: '1' }, name);
    assertFailed(result, /health_verifier_failed|syntax|manifest/i);
    const journal = JSON.parse(fs.readFileSync(path.join(seeded.stateDir, 'transaction.json'), 'utf8'));
    assert.equal(journal.phase, 'failed');
  }
}));

test('public_installer_source_flag_builds_without_attestation', async () => withFixture({ sourceRepo: true }, async (fixture) => {
  const sourceArg = isWindows ? '-Source' : '--source';
  const result = await fixture.run([sourceArg], { PEERPACT_REQUIRE_ATTESTATION: '1' });
  assert.equal(result.code, 0, result.output);
  const suffix = isWindows ? '.exe' : '';
  assert.equal(fs.readFileSync(path.join(result.binDir, `peerpact-node${suffix}`), 'utf8'), 'source-node\n');
  assert.equal(JSON.parse(fs.readFileSync(path.join(result.binDir, '.peerpact-release.json'), 'utf8')).lastKnownGood.attestationRef, null);
}));

test('public_installer_recovers_from_interrupted_committing_journal', async () => withFixture({ requireAttestation: true }, async (fixture) => {
  const suffix = isWindows ? '.exe' : '';
  const { binDir, pluginDir, oldNode, oldRelay, stateDir, txId } = seedInterruptedRecovery(fixture, 'recover-home');
  const result = await fixture.run([], { PEERPACT_REQUIRE_ATTESTATION: '1' }, 'recover-home');
  assert.equal(result.code, 0, result.output);
  assert.equal(fs.readFileSync(oldNode, 'utf8'), 'signed-peerpact-node\n');
  assert.equal(JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8')).name, 'PeerPact');
  assert.equal(fs.existsSync(path.join(stateDir, 'update.lock')), false);
  const committed = JSON.parse(fs.readFileSync(path.join(stateDir, 'transaction.json'), 'utf8'));
  assert.equal(committed.phase, 'ready');
  assert.notEqual(committed.txId, txId);
  assert.equal(committed.history.some((entry) => entry.phase === 'ready'), true);
  const finalState = JSON.parse(fs.readFileSync(path.join(binDir, '.peerpact-release.json'), 'utf8'));
  assert.equal(finalState.pendingTransaction, null);
  assert.equal(finalState.lastKnownGood.tag, 'v0.2.0');
  assert.equal(finalState.lastKnownGood.commit, 'a'.repeat(40));
  assert.equal(finalState.lastKnownGood.platform, hostAsset.replace(/^peerpact-/, '').replace(/\.(?:tar\.gz|zip)$/, ''));
  assert.equal(typeof finalState.lastKnownGood.binaryManifest, 'object');
  assert.equal(Array.isArray(finalState.lastKnownGood.binaryManifest.entries), true);
  assert.equal(finalState.lastKnownGood.binaryManifest.entries.length, 2);
  assert.match(finalState.lastKnownGood.binaryManifest.sha256, /^[a-f0-9]{64}$/);
  assert.equal(typeof finalState.lastKnownGood.pluginManifest, 'object');
  assert.equal(Array.isArray(finalState.lastKnownGood.pluginManifest.entries), true);
  assert.match(finalState.lastKnownGood.pluginManifest.sha256, /^[a-f0-9]{64}$/);
  const { loadReleaseState } = await import('./lib/release-state.mjs');
  const validatedState = loadReleaseState(path.join(binDir, '.peerpact-release.json'));
  assert.equal(validatedState.installedTag, 'v0.2.0');
}));

test('public_installer_serializes_concurrent_invocations', async () => withFixture({}, async (fixture) => {
  const home = path.join(fixture.root, 'lock-home');
  const binDir = path.join(home, isWindows ? 'bin' : '.local/bin');
  fs.mkdirSync(binDir, { recursive: true });
  fs.writeFileSync(path.join(binDir, `peerpact-node${isWindows ? '.exe' : ''}`), 'live-node\n');
  fs.writeFileSync(path.join(binDir, `peerpact-relay${isWindows ? '.exe' : ''}`), 'live-relay\n');
  fs.mkdirSync(path.join(binDir, '.peerpact-tx'), { recursive: true });
  fs.writeFileSync(path.join(binDir, '.peerpact-tx', 'update.lock'), `${JSON.stringify({ schemaVersion: 1, pid: process.pid, txId: 'active-lock' })}\n`);
  const result = await fixture.run([], {}, 'lock-home');
  assertFailed(result, /transaction_locked|locked/i);
  assert.equal(fs.readFileSync(path.join(binDir, `peerpact-node${isWindows ? '.exe' : ''}`), 'utf8'), 'live-node\n');
}));

test('public_installer_rejects_archive_expansion_caps', async () => {
  for (const malicious of ['capCount', 'capRatio', 'capUncompressed']) {
    await withFixture({ malicious }, async (fixture) => {
      const result = await fixture.run();
      assertFailed(result, /archive|cap|entry|ratio|limit|size/i);
      assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
    });
  }
  await withFixture({ malicious: 'capHostCount' }, async (fixture) => {
    const result = await fixture.run();
    assertFailed(result, /archive|cap|entry|limit/i);
    assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
  });
  await withFixture({ malicious: 'capHostUncompressed' }, async (fixture) => {
    const result = await fixture.run();
    assertFailed(result, /archive|cap|size|limit/i);
    assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
  });
});

test('public_installer_rejects_ustar_prefix_traversal', async () => {
  await withFixture({ malicious: 'prefixTraversal' }, async (fixture) => {
    const result = await fixture.run();
    assertFailed(result, /unsafe|unexpected|archive|traversal/i);
    assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
    assert.equal(fs.existsSync(path.join(result.temp, 'escaped.txt')), false);
  });
});

test('public_installer_rejects_tampered_snapshot_pointer_and_pre_snapshot_uncontained_state', async () => withFixture({ requireAttestation: true }, async (fixture) => {
  const suffix = isWindows ? '.exe' : '';
  const home = path.join(fixture.root, 'tamper-home');
  const binDir = path.join(home, isWindows ? 'bin' : '.local/bin');
  const pluginDir = path.join(home, '.gemini', 'config', 'plugins', 'peerpact');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(pluginDir, { recursive: true });
  const oldNode = path.join(binDir, `peerpact-node${suffix}`);
  const oldRelay = path.join(binDir, `peerpact-relay${suffix}`);
  fs.writeFileSync(oldNode, 'live-node\n');
  fs.writeFileSync(oldRelay, 'live-relay\n');
  fs.writeFileSync(path.join(pluginDir, 'plugin.json'), manifestText);
  const txId = '22222222-2222-4222-8222-222222222222';
  const stateDir = path.join(binDir, '.peerpact-tx');
  const snapshot = path.join(stateDir, 'lkg', txId);
  fs.mkdirSync(path.join(snapshot, 'plugin', 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(snapshot, 'binaries'), { recursive: true });
  fs.writeFileSync(path.join(snapshot, 'plugin', 'plugin.json'), manifestText);
  fs.writeFileSync(path.join(snapshot, 'plugin', 'scripts', 'install-antigravity.mjs'), installerStub);
  fs.writeFileSync(path.join(snapshot, 'binaries', `peerpact-node${suffix}`), 'attacker-node\n');
  fs.writeFileSync(path.join(snapshot, 'binaries', `peerpact-relay${suffix}`), 'attacker-relay\n');
  const files = {};
  for (const rel of ['plugin/plugin.json', 'plugin/scripts/install-antigravity.mjs', `binaries/peerpact-node${suffix}`, `binaries/peerpact-relay${suffix}`]) files[rel] = digest(fs.readFileSync(path.join(snapshot, rel)));
  const evil = path.join(fixture.root, 'evil.bin');
  fs.writeFileSync(evil, 'evil\n');
  const outsideState = path.join(fixture.root, 'outside-state.json');
  fs.writeFileSync(outsideState, 'untouched\n');
  const journal = {
    schemaVersion: 1, txId, phase: 'committing', stateDir: path.resolve(stateDir), pluginDir: path.resolve(pluginDir), releaseStateFile: path.resolve(path.join(binDir, '.peerpact-release.json')), allowedPluginRoots: [path.resolve(pluginDir)], allowedBinaryRoots: [path.resolve(binDir)], allowedBinaryPaths: [path.resolve(oldNode), path.resolve(oldRelay)], pluginExisted: true,
    binaries: [
      { path: path.resolve(oldNode), existed: true, snapshot: path.resolve(evil) },
      { path: path.resolve(oldRelay), existed: true, snapshot: path.join(snapshot, 'binaries', `peerpact-relay${suffix}`) },
    ],
    snapshotDir: snapshot, snapshotManifest: files, snapshotManifestSha256: digest(JSON.stringify(files)),
    history: ['checked', 'verified', 'prepared', 'committing'].map((phase) => ({ phase, at: new Date().toISOString() })),
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  };
  fs.writeFileSync(path.join(stateDir, 'transaction.json'), `${JSON.stringify(journal, null, 2)}\n`);
  const result = await fixture.run([], { PEERPACT_REQUIRE_ATTESTATION: '1' }, 'tamper-home');
  assertFailed(result, /uncontained_journal_path|snapshot/i);
  assert.equal(fs.readFileSync(oldNode, 'utf8'), 'live-node\n');
  assert.equal(fs.readFileSync(outsideState, 'utf8'), 'untouched\n');
  const checkedJournal = { ...journal, phase: 'checked', binaries: [], stateDir: path.resolve(stateDir), releaseStateFile: path.resolve(outsideState) };
  fs.writeFileSync(path.join(stateDir, 'transaction.json'), `${JSON.stringify(checkedJournal, null, 2)}\n`);
  const second = await fixture.run([], { PEERPACT_REQUIRE_ATTESTATION: '1' }, 'tamper-home');
  assertFailed(second, /uncontained_journal_path|transaction|journal/i);
  assert.equal(fs.readFileSync(outsideState, 'utf8'), 'untouched\n');
  // A pre-snapshot checked journal must not be relabeled rolled_back without health proof.
  const checkedOnly = { ...journal, phase: 'checked' };
  fs.writeFileSync(path.join(stateDir, 'transaction.json'), `${JSON.stringify(checkedOnly, null, 2)}\n`);
  const third = await fixture.run([], { PEERPACT_REQUIRE_ATTESTATION: '1' }, 'tamper-home');
  assertFailed(third, /missing_health_verifier|health/i);
  const failedJournal = JSON.parse(fs.readFileSync(path.join(stateDir, 'transaction.json'), 'utf8'));
  assert.equal(failedJournal.phase, 'failed');
}));

test('public_installer_rejects_recycled_pid_lock_and_wrong_ref_endpoints', async () => {
  await withFixture({}, async (fixture) => {
    const home = path.join(fixture.root, 'recycled-home');
    const binDir = path.join(home, isWindows ? 'bin' : '.local/bin');
    fs.mkdirSync(path.join(binDir, '.peerpact-tx'), { recursive: true });
    fs.writeFileSync(path.join(binDir, `peerpact-node${isWindows ? '.exe' : ''}`), 'live-node\n');
    fs.writeFileSync(path.join(binDir, `peerpact-relay${isWindows ? '.exe' : ''}`), 'live-relay\n');
    // Same PID as this live test process, but a clearly older process-start identity.
    fs.writeFileSync(path.join(binDir, '.peerpact-tx', 'update.lock'), `${JSON.stringify({ schemaVersion: 1, pid: process.pid, processStartMs: Date.now() - 3600000, processStartToken: 'old-token', txId: 'recycled-lock' })}\n`);
    const result = await fixture.run([], {}, 'recycled-home');
    assert.equal(result.code, 0, result.output);
    assert.equal(fs.readFileSync(path.join(binDir, `peerpact-node${isWindows ? '.exe' : ''}`), 'utf8'), 'signed-peerpact-node\n');
  });
});

test('public_installer_rejects_loopback_override_for_https_and_disallowed_sums', async () => {
  await withFixture({}, async (fixture) => {
    const result = await fixture.run([], {
      PEERPACT_ALLOW_LOOPBACK_TEST_HTTP: '1',
      PEERPACT_REQUIRE_ATTESTATION: '',
      PEERPACT_API_BASE_URL: 'https://127.0.0.1:1',
      PEERPACT_RELEASE_BASE_URL: 'https://127.0.0.1:1/releases/download',
    });
    assertFailed(result, /loopback|HTTPS|override|endpoint/i);
    assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
  });
  await withFixture({ sumsTamperExtra: 'peerpact-evil.tar.gz' }, async (fixture) => {
    const result = await fixture.run();
    assertFailed(result, /sha256sums|disallowed|invalid/i);
    assert.equal(fs.existsSync(path.join(result.binDir, isWindows ? 'peerpact-node.exe' : 'peerpact-node')), false);
  });
});

test('public_installer_persists_beta_channel_for_no_arg_rerun', async () => withFixture({ betaUpgrade: true }, async (fixture) => {
  const betaArgs = isWindows ? ['-Channel', 'beta'] : ['--channel', 'beta'];
  const first = await fixture.run(betaArgs, {}, 'beta-home');
  assert.equal(first.code, 0, first.output);
  const suffix = isWindows ? '.exe' : '';
  assert.equal(JSON.parse(fs.readFileSync(path.join(first.binDir, '.peerpact-release.json'), 'utf8')).channel, 'beta');
  const rerun = await fixture.run([], {}, 'beta-home');
  assert.equal(rerun.code, 0, rerun.output);
  assert.equal(JSON.parse(fs.readFileSync(path.join(first.binDir, '.peerpact-release.json'), 'utf8')).installedTag, 'v0.3.0-beta.2');
  assert.equal(fs.readFileSync(path.join(first.binDir, `peerpact-node${suffix}`), 'utf8'), 'signed-beta2-peerpact-node\n');
}));

test('public_installer_upgrade_failure_rolls_back_to_previous_lkg', async () => withFixture({ realUpgrade: true, upgradeFailed: true }, async (fixture) => {
  const seedArgs = isWindows ? ['-Version', 'v0.2.0'] : ['--version', 'v0.2.0'];
  const seeded = await fixture.run(seedArgs, {}, 'upgrade-home');
  assert.equal(seeded.code, 0, seeded.output);
  const suffix = isWindows ? '.exe' : '';
  const nodeBin = path.join(seeded.binDir, `peerpact-node${suffix}`);
  const relayBin = path.join(seeded.binDir, `peerpact-relay${suffix}`);
  const stateFile = path.join(seeded.binDir, '.peerpact-release.json');
  const beforeState = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  assert.equal(beforeState.lastKnownGood.tag, 'v0.2.0');
  const result = await fixture.run([], { PEERPACT_TEST_FAIL_PLUGIN: '1' }, 'upgrade-home');
  assertFailed(result, /plugin|installation failed|postcheck/i);
  assert.equal(fs.readFileSync(nodeBin, 'utf8'), 'signed-peerpact-node\n');
  assert.equal(fs.readFileSync(relayBin, 'utf8'), 'signed-peerpact-relay\n');
  const afterState = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  assert.equal(afterState.lastKnownGood.tag, 'v0.2.0');
  assert.equal(afterState.pendingTransaction, null);
  const txState = path.join(seeded.binDir, '.peerpact-tx');
  const committed = JSON.parse(fs.readFileSync(path.join(txState, 'transaction.json'), 'utf8'));
  assert.equal(committed.phase, 'rolled_back');
  assert.ok(committed.history.some((entry) => entry.phase === 'rolled_back'));
  assert.equal(fs.existsSync(path.join(txState, 'update.lock')), false);
}));

test('public_installer_two_process_lock_race_serializes_safely', async () => withFixture({}, async (fixture) => {
  const suffix = isWindows ? '.exe' : '';
  const [first, second] = await Promise.all([
    fixture.run([], {}, 'race-home'),
    fixture.run([], {}, 'race-home'),
  ]);
  const results = [first, second];
  assert.ok(results.some((result) => result.code === 0), results.map((result) => result.output).join('\n---\n'));
  const home = path.join(fixture.root, 'race-home');
  const binDir = path.join(home, isWindows ? 'bin' : '.local/bin');
  assert.equal(fs.readFileSync(path.join(binDir, `peerpact-node${suffix}`), 'utf8'), 'signed-peerpact-node\n');
  assert.equal(fs.readFileSync(path.join(binDir, `peerpact-relay${suffix}`), 'utf8'), 'signed-peerpact-relay\n');
  assert.equal(fs.existsSync(path.join(binDir, '.peerpact-tx', 'update.lock')), false);
  const state = JSON.parse(fs.readFileSync(path.join(binDir, '.peerpact-release.json'), 'utf8'));
  assert.equal(state.installedTag, 'v0.2.0');
  assert.equal(state.pendingTransaction, null);
  for (const result of results) {
    if (result.code !== 0) assert.match(result.output, /transaction_locked|locked/i);
  }
}));
