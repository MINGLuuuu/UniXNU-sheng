'use strict';

// No external modules. The envelope and all paths are fixed for the sheng build.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const header = Buffer.from('SHENG-DBR-1\n', 'ascii');
const runtime = 'UniXNU/out/sheng/macos-27.3-26C5035r/sheng_macos/runtime';
const utf8 = new TextDecoder('utf-8', { fatal: true });

function requireValid(ok) {
  if (!ok) throw new Error('Check failed');
}

function base64(value) {
  requireValid(typeof value === 'string' && value.length > 0);
  const bytes = Buffer.from(value, 'base64');
  requireValid(bytes.toString('base64') === value);
  return bytes;
}

function checkedDirectory(dir, create = false) {
  requireValid(path.isAbsolute(dir));
  const root = path.parse(dir).root;
  let current = root;
  for (const part of path.relative(root, dir).split(path.sep)) {
    if (!part) continue;
    current = path.join(current, part);
    if (create && !fs.lstatSync(current, { throwIfNoEntry: false })) {
      fs.mkdirSync(current, { mode: 0o700 });
    }
    // lstat does not follow symlinks, including Windows junctions.
    requireValid(fs.lstatSync(current).isDirectory());
  }
  return current;
}

function readEnvelope() {
  const vault = checkedDirectory(path.resolve('vault'));
  const file = path.join(vault, 'installation.enc');
  requireValid(fs.lstatSync(file).isFile());
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const st = fs.fstatSync(fd);
    requireValid(st.isFile() && st.size > header.length + 28 && st.size <= 96 * 1024 * 1024);
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function openSeed() {
  const key = base64(process.env.SHENG_SEED_KEY);
  delete process.env.SHENG_SEED_KEY;
  requireValid(key.length === 32);
  const bytes = readEnvelope();
  requireValid(bytes.subarray(0, header.length).equals(header));
  const start = header.length + 12;
  const cipher = crypto.createDecipheriv('aes-256-gcm', key, bytes.subarray(header.length, start),
    { authTagLength: 16 });
  key.fill(0);
  cipher.setAAD(header);
  cipher.setAuthTag(bytes.subarray(-16));
  // Complete GCM authentication before parsing, staging or using any plaintext.
  const plain = Buffer.concat([cipher.update(bytes.subarray(start, -16)), cipher.final()]);
  const record = JSON.parse(utf8.decode(plain));
  plain.fill(0);
  const { format, data_b64, inputs_b64, seed_sha256, volume_uuid, chip_id } = record;
  requireValid(format === 1 && typeof chip_id === 'string' && /^[0-9a-f]{8}$/.test(chip_id));
  requireValid(typeof volume_uuid === 'string' &&
    /^(?:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9a-f]{32})$/i.test(volume_uuid));
  const data = base64(data_b64);
  const inputs = base64(inputs_b64);
  const meta = JSON.parse(utf8.decode(inputs));
  requireValid(crypto.createHash('sha256').update(data).digest('hex') === seed_sha256);
  requireValid(meta.inputs.data_ramdisk.sha256 === seed_sha256);
  requireValid(meta.data_volume_uuid.toLowerCase() === volume_uuid.toLowerCase());
  return { data, inputs, seed_sha256, volume_uuid, chip_id };
}

function restore(seed) {
  const temp = checkedDirectory(process.env.RUNNER_TEMP);
  const dest = checkedDirectory(path.resolve(runtime), true);
  const { seed_sha256, volume_uuid } = seed;
  const files = [
    [path.join(dest, 'data.dbr'), seed.data],
    [path.join(dest, 'inputs.json'), seed.inputs],
    [path.join(temp, 'seed-expected.json'), JSON.stringify({ seed_sha256, volume_uuid })],
    [path.join(temp, 'seed-platform'), seed.chip_id],
  ];
  for (const [file] of files) requireValid(!fs.lstatSync(file, { throwIfNoEntry: false }));
  const created = [];
  try {
    for (const [file, value] of files) {
      const fd = fs.openSync(file, 'wx', 0o600);
      created.push(file);
      try {
        fs.writeFileSync(fd, value);
      } finally {
        fs.closeSync(fd);
      }
    }
  } catch (error) {
    for (const file of created) {
      try { fs.unlinkSync(file); } catch { /* Runner cleanup also removes its staging directory. */ }
    }
    throw error;
  }
}

try {
  const mode = process.argv[2];
  requireValid(process.argv.length === 3 && ['verify', 'restore'].includes(mode));
  const seed = openSeed();
  if (mode === 'restore') restore(seed);
  console.log('Installation seed verified.');
} catch {
  // No exception messages, input values, file contents or identifiers in public logs.
  console.error('Installation seed check failed.');
  process.exitCode = 1;
}
