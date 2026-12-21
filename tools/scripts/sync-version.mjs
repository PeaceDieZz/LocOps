import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../..');

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

const JSON_MANIFESTS = [
  'package.json',
  'apps/desktop/package.json',
  'apps/installer/package.json',
  'apps/desktop/src-tauri/tauri.conf.json',
  'apps/installer/src-tauri/tauri.conf.json',
];

const WORKSPACE_MEMBER_CARGO_TOMLS = [
  'apps/desktop/src-tauri/Cargo.toml',
  'apps/installer/src-tauri/Cargo.toml',
  'crates/locops-core/Cargo.toml',
  'crates/locops-docker/Cargo.toml',
  'crates/locops-gateway/Cargo.toml',
  'crates/locops-helper/Cargo.toml',
  'crates/locops-platform/Cargo.toml',
  'crates/locops-secrets/Cargo.toml',
  'crates/locops-storage/Cargo.toml',
];

function abs(rel) {
  return resolve(repoRoot, rel);
}

function readJsonVersion(rel) {
  const data = JSON.parse(readFileSync(abs(rel), 'utf8'));
  return typeof data.version === 'string' ? data.version : null;
}

function writeJsonVersion(rel, nextVersion) {
  const path = abs(rel);
  const raw = readFileSync(path, 'utf8');
  const eol = raw.includes('\r\n') ? '\r\n' : '\n';
  const hadTrailingNewline = raw.endsWith('\n');
  const data = JSON.parse(raw);
  data.version = nextVersion;
  let formatted = `${JSON.stringify(data, null, 2)}${hadTrailingNewline ? '\n' : ''}`;
  if (eol === '\r\n') {
    formatted = formatted.replace(/\n/g, '\r\n');
  }
  writeFileSync(path, formatted, 'utf8');
}

function readWorkspaceCargoVersion() {
  const raw = readFileSync(abs('Cargo.toml'), 'utf8');
  const blockMatch = raw.match(/\[workspace\.package\][\s\S]*?(?=\r?\n\[|$)/);
  if (!blockMatch) return null;
  const verMatch = blockMatch[0].match(/^\s*version\s*=\s*"([^"]+)"/m);
  return verMatch ? verMatch[1] : null;
}

function writeWorkspaceCargoVersion(nextVersion) {
  const path = abs('Cargo.toml');
  const raw = readFileSync(path, 'utf8');
  const updated = raw.replace(
    /(\[workspace\.package\][\s\S]*?^\s*version\s*=\s*")([^"]+)(")/m,
    `$1${nextVersion}$3`
  );
  if (updated === raw && readWorkspaceCargoVersion() !== nextVersion) {
    throw new Error('Could not locate [workspace.package] version in Cargo.toml');
  }
  writeFileSync(path, updated, 'utf8');
}

function usesWorkspaceVersion(rel) {
  const raw = readFileSync(abs(rel), 'utf8');
  const pkgMatch = raw.match(/\[package\][\s\S]*?(?=\r?\n\[|$)/);
  if (!pkgMatch) return false;
  return /^\s*version\.workspace\s*=\s*true\b/m.test(pkgMatch[0]);
}

function checkAllVersions() {
  const expected = readJsonVersion('package.json');
  const errors = [];

  if (!expected || !SEMVER_RE.test(expected)) {
    errors.push(`package.json has invalid version: ${String(expected)}`);
  }

  for (const rel of JSON_MANIFESTS.slice(1)) {
    const actual = readJsonVersion(rel);
    if (actual !== expected) {
      errors.push(`${rel}: expected version "${expected}", got "${String(actual)}"`);
    }
  }

  const cargoWsVer = readWorkspaceCargoVersion();
  if (cargoWsVer !== expected) {
    errors.push(
      `Cargo.toml [workspace.package]: expected version "${expected}", got "${String(cargoWsVer)}"`
    );
  }

  for (const rel of WORKSPACE_MEMBER_CARGO_TOMLS) {
    if (!usesWorkspaceVersion(rel)) {
      errors.push(`${rel}: must use "version.workspace = true" inside [package]`);
    }
  }

  if (errors.length > 0) {
    console.error('[version:check] Version drift detected:');
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    console.error('Run `pnpm version:set <X.Y.Z>` to synchronize all manifests cleanly.');
    process.exit(1);
  }

  console.log(
    `[version:check] All manifests and ${WORKSPACE_MEMBER_CARGO_TOMLS.length} Cargo crates are synchronized at v${expected}.`
  );
}

function setAllVersions(nextVersion) {
  if (!nextVersion || !SEMVER_RE.test(nextVersion)) {
    console.error(
      `Invalid SemVer "${String(nextVersion)}". Usage: node tools/scripts/sync-version.mjs --set <X.Y.Z>`
    );
    process.exit(2);
  }

  for (const rel of JSON_MANIFESTS) {
    writeJsonVersion(rel, nextVersion);
  }
  writeWorkspaceCargoVersion(nextVersion);
  checkAllVersions();
}

const args = process.argv.slice(2);
if (args.includes('--check') || args.length === 0) {
  checkAllVersions();
} else if (args[0] === '--set' && args[1]) {
  setAllVersions(args[1].trim());
} else {
  console.error('Usage: node tools/scripts/sync-version.mjs [--check | --set <X.Y.Z>]');
  process.exit(2);
}
