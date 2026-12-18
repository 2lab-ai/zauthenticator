#!/usr/bin/env node
// Run from the repo root. "plan" needs the event checkout, all tags and a fresh origin/main.
// "set" applies the same version to the test and publish checkouts, without rewriting other fields.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';

const manifest = 'extension/manifest.json';
const source = fs.readFileSync(manifest, 'utf8');
const current = JSON.parse(source).version;
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();

function valid(version) {
  return typeof version === 'string' && /^(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){2}$/.test(version)
    && version !== '0.0.0' && version.split('.').every((part) => Number(part) <= 65535);
}

function compare(a, b) {
  const [x, y, z] = a.split('.').map(Number);
  const [i, j, k] = b.split('.').map(Number);
  return x - i || y - j || z - k;
}

function withVersion(version) {
  if (!valid(version) || compare(version, current) < 0) throw new Error('Invalid version or downgrade');
  if (version === current) return source;
  const updated = source.replace(/("version"\s*:\s*)"[^"]*"/, (_, prefix) => prefix + JSON.stringify(version));
  if (JSON.parse(updated).version !== version) throw new Error('Cannot update manifest version');
  return updated;
}

function plan() {
  const { GITHUB_REF: ref, GITHUB_SHA: sha } = process.env;
  if (git('rev-parse', 'HEAD') !== sha) throw new Error('Checkout differs from the event commit');
  if (git('rev-parse', '--is-shallow-repository') !== 'false') throw new Error('Fetch full release history');
  const latest = git('tag', '--list', 'v*').split('\n').map((tag) => tag.slice(1)).filter(valid).sort(compare).at(-1);
  const latestCommit = latest && git('rev-parse', 'refs/tags/v' + latest + '^{commit}');

  if (ref !== 'refs/heads/main') {
    if (ref !== 'refs/tags/v' + current || current !== latest || sha !== latestCommit) {
      throw new Error('Expected main or the latest stable tag matching this commit and its manifest');
    }
    return { version: current };
  }

  const tip = git('rev-parse', 'refs/remotes/origin/main');
  if (tip !== sha) {
    // Retrying after an atomic version commit + tag push must not allocate a second version.
    if (tip === latestCommit && git('show', '-s', '--format=%P', tip) === sha
        && git('show', '-s', '--format=%s', tip) === 'chore(release): v' + latest
        && git('diff', '--name-only', sha, tip) === manifest
        && git('show', tip + ':' + manifest) === withVersion(latest).trim()) {
      return { version: latest };
    }
    return { version: current, skip: true };
  }
  if (sha === latestCommit) {
    if (current !== latest) throw new Error('Existing tag conflicts with manifest');
    return { version: current };
  }
  if (!latest || compare(current, latest) > 0) return { version: current };

  const [major, minor, patch] = latest.split('.');
  if (patch === '65535') throw new Error('Patch is at 65535. Set a higher minor or major version.');
  return { version: [major, minor, Number(patch) + 1].join('.') };
}

try {
  if (!valid(current)) throw new Error('Invalid manifest version');
  const [command, version] = process.argv.slice(2);
  if (command === 'plan') {
    const { version: target, skip = false } = plan();
    console.log('version=' + target);
    console.log('bump=' + (target !== current));
    console.log('skip=' + skip);
  } else if (command === 'set') {
    fs.writeFileSync(manifest, withVersion(version));
  } else {
    throw new Error('Usage: release-version.mjs plan | set X.Y.Z');
  }
} catch (error) {
  console.error('release-version: ' + error.message);
  process.exitCode = 1;
}
