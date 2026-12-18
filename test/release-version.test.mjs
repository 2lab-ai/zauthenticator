import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../scripts/release-version.mjs', import.meta.url));
const main = 'refs/heads/main';

function fixture(t, version = '0.4.0') {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'zauth-version-'));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const manifest = path.join(cwd, 'extension/manifest.json');
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
  function commit(subject) {
    git('add', '.');
    git('-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', subject, '--allow-empty', '--no-gpg-sign');
    git('update-ref', 'refs/remotes/origin/main', 'HEAD');
    return git('rev-parse', 'HEAD');
  }

  git('init', '-qb', 'main');
  fs.mkdirSync(path.dirname(manifest));
  fs.writeFileSync(manifest, '{"manifest_version":3, "version" : "' + version + '", "name":"test"}\n');
  const sha = commit('base');
  function run(args, ref = main, event = sha) {
    return spawnSync(process.execPath, [script, ...args], {
      cwd, encoding: 'utf8', env: { ...process.env, GITHUB_REF: ref, GITHUB_SHA: event },
    });
  }
  function plan(ref, event) {
    const result = run(['plan'], ref, event);
    assert.equal(result.status, 0, result.stderr);
    return result.stdout;
  }
  return { cwd, manifest, git, commit, run, plan, sha };
}

test('automatic releases use the highest stable tag numerically and increment the patch', (t) => {
  const { git, commit, plan } = fixture(t);
  git('tag', 'v0.4.0');
  const head = commit('fix');
  assert.equal(plan(main, head), 'version=0.4.1\nbump=true\nskip=false\n');
  for (const tag of ['v0.4.9', 'v0.4.10', 'v1.0.0-rc.1', 'v0.5', 'other']) git('tag', tag, 'HEAD^');
  assert.equal(plan(main, head), 'version=0.4.11\nbump=true\nskip=false\n');
});

test('a higher manifest version takes precedence and replays keep that same version', (t) => {
  const { run, git, commit, plan } = fixture(t);
  git('tag', 'v0.4.0');
  assert.equal(run(['set', '0.5.0']).status, 0);
  const head = commit('feature');
  const expected = 'version=0.5.0\nbump=false\nskip=false\n';
  assert.equal(plan(main, head), expected);
  git('-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'tag', '-a', 'v0.5.0', '-m', 'Annotated release');
  assert.equal(plan(main, head), expected);
  assert.equal(plan('refs/tags/v0.5.0', head), expected);
});

test('replaying the parent of a tagged version commit reuses the release', (t) => {
  const { git, commit, run, plan } = fixture(t);
  git('tag', 'v0.4.0');
  const head = commit('fix');
  assert.equal(run(['set', '0.4.1']).status, 0);
  const release = commit('chore(release): v0.4.1');
  git('tag', 'v0.4.1');
  assert.equal(plan(main, release), 'version=0.4.1\nbump=false\nskip=false\n');
  git('checkout', '-q', '--detach', head);
  assert.equal(plan(main, head), 'version=0.4.1\nbump=true\nskip=false\n');
});

test('newer main supersedes stale events even when the newer commit imitates a release', (t) => {
  const { cwd, git, commit, run, plan, sha } = fixture(t);
  assert.equal(run(['set', '0.4.1']).status, 0);
  fs.writeFileSync(path.join(cwd, 'other'), 'different code');
  commit('chore(release): v0.4.1');
  git('tag', 'v0.4.1');
  git('checkout', '-q', '--detach', sha);
  assert.match(plan(), /skip=true\n$/);
});

test('manual releases require a matching stable tag and cannot downgrade', (t) => {
  const { git, run } = fixture(t);
  for (const ref of ['refs/heads/dev', 'refs/tags/v0.4.1', 'refs/tags/v0.4.0-beta']) {
    assert.notEqual(run(['plan'], ref).status, 0);
  }
  git('tag', 'v0.4.0');
  git('tag', 'v0.4.1');
  assert.notEqual(run(['plan'], 'refs/tags/v0.4.0').status, 0);
});

test('set preserves formatting and rejects downgrades and invalid Chromium versions', (t) => {
  const { manifest, run } = fixture(t);
  const before = fs.readFileSync(manifest, 'utf8');
  for (const value of ['0.3.9', '0.00.1', '1.2', '0.4.65536', '0.0.0', '1.2.3\nbump=true']) {
    assert.notEqual(run(['set', value]).status, 0);
  }
  assert.equal(fs.readFileSync(manifest, 'utf8'), before);
  for (let i = 0; i < 2; i++) assert.equal(run(['set', '0.4.1']).status, 0);
  assert.equal(fs.readFileSync(manifest, 'utf8'), before.replace('0.4.0', '0.4.1'));
});

test('automatic patch overflow requires an explicit higher version', (t) => {
  const { git, commit, run } = fixture(t, '1.2.65535');
  git('tag', 'v1.2.65535');
  const result = run(['plan'], main, commit('fix'));
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /65535/);
});
