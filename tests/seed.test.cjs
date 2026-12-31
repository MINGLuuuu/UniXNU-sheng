'use strict';

// All inputs, keys and output paths are synthetic. Never use the repository vault.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const cli = path.resolve(__dirname, '../build/seed.cjs');
const data = crypto.randomBytes(65537);
const digest = crypto.createHash('sha256').update(data).digest('hex');
const uuid = crypto.randomUUID();
const chip = '12abcdef';
const key = crypto.randomBytes(32);
const input = Buffer.from(JSON.stringify({
  inputs: { data_ramdisk: { sha256: digest } }, data_volume_uuid: uuid.toUpperCase(),
}) + '\n');
const record = {
  format: 1, seed_sha256: digest, volume_uuid: uuid, chip_id: chip,
  data_b64: data.toString('base64'), inputs_b64: input.toString('base64'),
};

function seal(value) {
  const iv = crypto.randomBytes(12);
  const header = Buffer.from('SHENG-DBR-1\n');
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(header);
  return Buffer.concat([header, iv, cipher.update(JSON.stringify(value)), cipher.final(), cipher.getAuthTag()]);
}

function fixture(t) {
  const parent = fs.realpathSync(os.tmpdir());
  const cwd = fs.mkdtempSync(path.join(parent, 'sheng-fixture-'));
  t.after(() => {
    assert.equal(path.dirname(cwd), parent);
    assert.ok(path.basename(cwd).startsWith('sheng-fixture-'));
    fs.rmSync(cwd, { recursive: true, force: true });
  });
  const tmp = path.join(cwd, 'runner-temp');
  const dest = path.join(cwd, 'UniXNU/out/sheng/macos-27.3-26C5035r/sheng_macos/runtime');
  const vault = path.join(cwd, 'vault');
  const enc = path.join(vault, 'installation.enc');
  fs.mkdirSync(tmp);
  fs.mkdirSync(vault);
  fs.writeFileSync(enc, seal(record));
  function run(mode, ok, suppliedKey = key.toString('base64')) {
    const env = { SHENG_SEED_KEY: suppliedKey, RUNNER_TEMP: tmp };
    if (process.platform === 'win32') env.SystemRoot = process.env.SystemRoot;
    const r = spawnSync(process.execPath, [cli, mode], { cwd, env, encoding: 'utf8', timeout: 15000 });
    assert.ifError(r.error);
    assert.equal(r.status, ok ? 0 : 1);
    // Exact log allowlist, including malformed input and wrong-key paths.
    assert.equal(r.stdout.trim(), ok ? 'Installation seed verified.' : '');
    assert.equal(r.stderr.trim(), ok ? '' : 'Installation seed check failed.');
  }
  function empty() {
    assert.equal(fs.existsSync(dest), false);
    assert.deepEqual(fs.readdirSync(tmp), []);
  }
  return { cwd, tmp, dest, vault, enc, run, empty };
}

test('verify authenticates in memory and ignores the runtime output paths', t => {
  const f = fixture(t);
  f.run('verify', true);
  f.empty();
  assert.deepEqual(fs.readdirSync(f.cwd).sort(), ['runner-temp', 'vault']);
});

test('restore preserves exact bytes, validates mixed-case UUID and refuses overwrite', t => {
  const f = fixture(t);
  f.run('restore', true);
  f.run('restore', false);
  const expected = [
    [f.dest, 'data.dbr', data], [f.dest, 'inputs.json', input],
    [f.tmp, 'seed-platform', Buffer.from(chip)],
    [f.tmp, 'seed-expected.json', Buffer.from(JSON.stringify({ seed_sha256: digest, volume_uuid: uuid }))],
  ];
  for (const [dir, name, content] of expected) {
    const file = path.join(dir, name);
    assert.deepEqual(fs.readFileSync(file), content);
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  }
  assert.deepEqual(fs.readdirSync(f.dest).sort(), ['data.dbr', 'inputs.json']);
  assert.deepEqual(fs.readdirSync(f.tmp).sort(), ['seed-expected.json', 'seed-platform']);
});

test('tampered header, nonce, ciphertext, tag and truncated input are rejected before staging', t => {
  const f = fixture(t);
  const blob = fs.readFileSync(f.enc);
  for (const idx of [0, 13, 37, blob.length - 1]) {
    const bad = Buffer.from(blob);
    bad[idx] ^= 1;
    fs.writeFileSync(f.enc, bad);
    f.run('restore', false);
    f.empty();
  }
  fs.writeFileSync(f.enc, blob.subarray(0, 39));
  f.run('restore', false);
  f.empty();
});

test('wrong key, malformed key and unsupported mode fail with non-sensitive logs', t => {
  const f = fixture(t);
  for (const bad of ['', 'not-a-key', crypto.randomBytes(32).toString('base64')]) {
    f.run('restore', false, bad);
  }
  f.run('unexpected', false);
  f.empty();
});

test('authenticated but inconsistent records cannot be restored', t => {
  const f = fixture(t);
  for (const change of [
    { format: 2 }, { volume_uuid: crypto.randomUUID() }, { chip_id: 'BAD\nDATA' },
    { data_b64: 'YQ==' }, { data_b64: record.data_b64 + '!' },
    { seed_sha256: '0'.repeat(64) },
    { inputs_b64: Buffer.from(input.toString().replace(digest, '0'.repeat(64))).toString('base64') },
    { inputs_b64: Buffer.from('sensitive JSON parse error').toString('base64') },
  ]) {
    fs.writeFileSync(f.enc, seal({ ...record, ...change }));
    f.run('restore', false);
    f.empty();
  }
});

test('preexisting final output blocks all writes', t => {
  const f = fixture(t);
  const existing = path.join(f.tmp, 'seed-platform');
  fs.writeFileSync(existing, 'unchanged');
  f.run('restore', false);
  assert.equal(fs.readFileSync(existing, 'utf8'), 'unchanged');
  assert.deepEqual(fs.readdirSync(f.tmp), ['seed-platform']);
  assert.deepEqual(fs.readdirSync(f.dest), []);
});

test('symlinked destination directory cannot redirect writes', t => {
  const f = fixture(t);
  fs.symlinkSync(f.tmp, path.join(f.cwd, 'UniXNU'), 'junction');
  f.run('restore', false);
  assert.deepEqual(fs.readdirSync(f.tmp), []);
});

test('symlinked vault cannot redirect reads', t => {
  const f = fixture(t);
  const alternative = path.join(f.cwd, 'alternative');
  fs.renameSync(f.vault, alternative);
  fs.symlinkSync(alternative, f.vault, 'junction');
  f.run('verify', false);
  f.empty();
});
