import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";

const fixture = () => {
  const integrity = 'sha512-' + Buffer.alloc(64, 1).toString('base64');
  const lock = { name: 'fixture', version: '0.4.0', lockfileVersion: 3, packages: {
    '': { name: 'fixture', version: '0.4.0' },
    'node_modules/alpha': { version: '1.2.3', resolved: 'https://registry.npmjs.org/alpha/-/alpha-1.2.3.tgz', integrity }
  } };
  const component = (name, version, location) => ({ 'bom-ref': name + '@' + version, name, version, type: 'library', purl: 'pkg:npm/' + name + '@' + version,
    properties: [{ name: 'cdx:npm:package:path', value: location }] });
  const dependency = component('alpha', '1.2.3', 'node_modules/alpha');
  dependency.hashes = [{ alg: 'SHA-512', content: Buffer.alloc(64, 1).toString('hex') }];
  const bom = { bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, serialNumber: 'urn:uuid:random-fixture',
    metadata: { timestamp: '2026-01-01T00:00:00Z', component: component('fixture', '0.4.0', '') },
    components: [dependency], dependencies: [{ ref: 'fixture@0.4.0', dependsOn: ['alpha@1.2.3'] }, { ref: 'alpha@1.2.3', dependsOn: [] }] };
  return { lock, bom };
};

test("release identity agrees across the root manifest, lockfile and plugin", async () => {
  const read = async (file) => JSON.parse(await fs.readFile(new URL('../../../' + file, import.meta.url), "utf8"));
  const pkg = await read("package.json"), lock = await read("package-lock.json"), plugin = await read(".cursor-plugin/plugin.json");
  assert.equal(pkg.version, plugin.version);
  assert.equal(lock.version, plugin.version);
  assert.equal(lock.packages[""].version, plugin.version);
});

test("release SBOM normalization is deterministic and covers exact locked components", async () => {
  const { normalizeSbom } = await import('../../../scripts/lib/release-evidence.mjs');
  const { lock, bom } = fixture(); const before = structuredClone(bom);
  const first = normalizeSbom(lock, bom);
  bom.serialNumber = 'urn:uuid:other'; bom.metadata.timestamp = '2026-02-01T00:00:00Z'; bom.dependencies.reverse();
  assert.deepEqual(normalizeSbom(lock, bom), first);
  assert.equal(first.serialNumber, undefined); assert.equal(first.metadata.timestamp, undefined);
  assert.equal(first.components.length, 1); assert.equal(before.serialNumber, 'urn:uuid:random-fixture');
});

test("release SBOM rejects missing, extra, guessed, unhashed and dangling evidence", async () => {
  const { normalizeSbom } = await import('../../../scripts/lib/release-evidence.mjs');
  for (const mutate of [
    (_, b) => b.components.pop(), (_, b) => b.components.push(structuredClone(b.components[0])),
    (_, b) => b.components[0].version = '9.0.0', (_, b) => b.components[0].purl = 'pkg:npm/beta@1.2.3',
    (_, b) => delete b.components[0].hashes, (_, b) => b.components[0].hashes[0].content = '00',
    (_, b) => b.dependencies[0].dependsOn.push('missing@1.0.0'), (_, b) => b.dependencies.pop(),
    (_, b) => b.components[0].properties[0].value = '../private',
    (l) => l.packages['node_modules/alpha'].version = '^1.2.3',
    (l) => l.packages['node_modules/alpha'].resolved = 'https://token@registry.npmjs.org/alpha',
    (l) => l.packages['node_modules/link'] = { link: true, resolved: '../outside' },
    (_, b) => b.bomFormat = 'invented', (l) => l.lockfileVersion = 1
  ]) { const { lock, bom } = fixture(); mutate(lock, bom); assert.throws(() => normalizeSbom(lock, bom)); }
});

test("identical duplicate package identities retain every location without duplicate BOM references", async () => {
  const { normalizeSbom } = await import('../../../scripts/lib/release-evidence.mjs');
  const { lock, bom } = fixture();
  const location = 'node_modules/other/node_modules/alpha';
  lock.packages[location] = structuredClone(lock.packages['node_modules/alpha']);
  const duplicate = structuredClone(bom.components[0]); duplicate.properties[0].value = location;
  bom.components.push(duplicate); bom.dependencies.push(structuredClone(bom.dependencies[1]));
  const result = normalizeSbom(lock, bom);
  assert.equal(result.components.length, 1); assert.equal(result.dependencies.length, 2);
  assert.deepEqual(result.components[0].properties.filter((p) => p.name === 'cdx:npm:package:path').map((p) => p.value).sort(), ['node_modules/alpha', location]);
  bom.dependencies.at(-1).dependsOn.push('fixture@0.4.0');
  assert.throws(() => normalizeSbom(lock, bom), /ambiguous|Conflicting/i);
});

// npm 11 omits cdx:npm:package:path and lists each package identity once, even when it is locked at several locations.
const npm11Shape = (bom) => {
  const strip = (component) => ({ ...component, properties: component.properties.filter((p) => p.name !== 'cdx:npm:package:path') });
  const seen = new Set(), components = [];
  for (const component of bom.components) if (!seen.has(component['bom-ref'])) { seen.add(component['bom-ref']); components.push(strip(component)); }
  const dependencies = [...new Map(bom.dependencies.map((edge) => [edge.ref, edge])).values()];
  return { ...bom, metadata: { ...bom.metadata, component: strip(bom.metadata.component) }, components, dependencies };
};
const withDuplicateLocation = () => {
  const { lock, bom } = fixture(); const location = 'node_modules/other/node_modules/alpha';
  lock.packages[location] = structuredClone(lock.packages['node_modules/alpha']);
  const duplicate = structuredClone(bom.components[0]); duplicate.properties[0].value = location;
  bom.components.push(duplicate); bom.dependencies.push(structuredClone(bom.dependencies[1]));
  return { lock, bom, location };
};

test("npm 11 SBOM output without lockfile locations normalizes exactly like npm 10 output", async () => {
  const { normalizeSbom } = await import('../../../scripts/lib/release-evidence.mjs');
  for (const make of [fixture, withDuplicateLocation]) {
    const { lock, bom } = make(); const npm11 = npm11Shape(bom);
    assert.ok(npm11.components.every((c) => !c.properties.some((p) => p.name === 'cdx:npm:package:path')));
    assert.deepEqual(normalizeSbom(lock, npm11), normalizeSbom(lock, bom));
  }
  const { lock, bom, location } = withDuplicateLocation(); const npm11 = npm11Shape(bom);
  assert.equal(npm11.components.length, 1);
  const before = structuredClone(npm11); const result = normalizeSbom(lock, npm11);
  assert.deepEqual(npm11, before);
  assert.deepEqual(result.components[0].properties.filter((p) => p.name === 'cdx:npm:package:path').map((p) => p.value).sort(), ['node_modules/alpha', location]);
  delete npm11.components[0].properties; delete npm11.metadata.component.properties;
  assert.equal(normalizeSbom(lock, npm11).components.length, 1);
});

test("npm 11 SBOM output keeps identity, provenance, coverage and graph checks strict", async () => {
  const { normalizeSbom } = await import('../../../scripts/lib/release-evidence.mjs');
  const cases = [
    [fixture, (_, b) => b.components.pop()],
    [fixture, (_, b) => b.components.push(structuredClone(b.components[0]))],
    [fixture, (_, b) => { const extra = structuredClone(b.components[0]); extra['bom-ref'] = 'beta@1.0.0'; extra.name = 'beta'; extra.version = '1.0.0'; extra.purl = 'pkg:npm/beta@1.0.0'; b.components.push(extra); b.dependencies.push({ ref: 'beta@1.0.0', dependsOn: [] }); }],
    [fixture, (_, b) => b.components[0].version = '9.0.0'],
    [fixture, (_, b) => b.components[0].purl = 'pkg:npm/beta@1.2.3'],
    [fixture, (_, b) => b.components[0]['bom-ref'] = 'alpha@9.9.9'],
    [fixture, (_, b) => b.metadata.component['bom-ref'] = 'renamed@0.4.0'],
    [fixture, (_, b) => delete b.components[0].hashes],
    [fixture, (_, b) => b.components[0].hashes[0].content = '00'],
    [fixture, (_, b) => b.dependencies[0].dependsOn.push('missing@1.0.0')],
    [fixture, (_, b) => b.dependencies.pop()],
    [fixture, (l) => l.packages['node_modules/alpha'].resolved = 'https://token@registry.npmjs.org/alpha'],
    [fixture, (_, b) => b.components[0].properties.push({ name: 'cdx:npm:package:path', value: 'node_modules/alpha' })],
    [withDuplicateLocation, (l, _, location) => l.packages[location].integrity = 'sha512-' + Buffer.alloc(64, 2).toString('base64')],
    [withDuplicateLocation, (l, _, location) => l.packages[location].resolved = 'https://registry.npmjs.org/alpha/-/alpha-other.tgz'],
    [withDuplicateLocation, (l, _, location) => l.packages[location].version = '1.2.4']
  ];
  for (const [make, mutate] of cases) {
    const { lock, bom, location } = make(); const npm11 = npm11Shape(bom); mutate(lock, npm11, location);
    assert.throws(() => normalizeSbom(lock, npm11), (error) => error.constructor === Error);
  }
});

test("release evidence refuses failed or malformed SBOM subprocesses and lock mutation", async () => {
  const { collectSbom } = await import('../../../scripts/lib/release-evidence.mjs');
  const { createPrivateTempDir, removePrivateTempDir } = await import('../src/paths.mjs');
  const path = await import('node:path');
  const root = await createPrivateTempDir();
  try {
    const { lock, bom } = fixture(); const file = path.join(root, 'package-lock.json');
    await fs.writeFile(file, JSON.stringify(lock));
    for (const output of [{ ok: false, stdoutBuffer: Buffer.from(JSON.stringify(bom)) }, { ok: true, stdoutBuffer: Buffer.from('{invalid') }]) {
      await assert.rejects(collectSbom(root, { runner: async () => output }));
    }
    let seen;
    const result = await collectSbom(root, { runner: async (options) => { seen = options; return { ok: true, stdoutBuffer: Buffer.from(JSON.stringify(bom)) }; } });
    assert.equal(result.sbom.components[0].version, '1.2.3');
    const npm11 = await collectSbom(root, { runner: async () => ({ ok: true, stdoutBuffer: Buffer.from(JSON.stringify(npm11Shape(bom))) }) });
    assert.equal(npm11.sbom_sha256, result.sbom_sha256);
    for (const flag of ['--offline', '--ignore-scripts', '--package-lock-only', '--include=dev', '--include=optional', '--include=peer']) assert.ok(seen.args.includes(flag));
    await assert.rejects(collectSbom(root, { runner: async () => { await fs.appendFile(file, ' '); return { ok: true, stdoutBuffer: Buffer.from(JSON.stringify(bom)) }; } }), /changed/);
  } finally { await removePrivateTempDir(root); }
});

test("release sidecars are checksum-bound, repeatable and cannot overwrite changed evidence or escape output roots", async (t) => {
  const { collectReleaseEvidence } = await import('../../../scripts/lib/release-evidence.mjs');
  const { fixture: artifactFixture } = await import('../../cli/test/helpers/lifecycle-fixture.mjs');
  const path = await import('node:path'); const crypto = await import('node:crypto');
  const f = await artifactFixture(t); const { lock, bom } = fixture();
  await fs.mkdir(path.join(f.root, 'dist'));
  await fs.cp(f.artifactRoot, path.join(f.root, 'dist/cursor'), { recursive: true });
  await fs.writeFile(path.join(f.root, 'package-lock.json'), JSON.stringify(lock));
  await fs.writeFile(path.join(f.root, 'package.json'), JSON.stringify({ name: 'fixture', version: '0.4.0' }));
  const runner = async ({ command, args }) => command === 'npm' ? { ok: true, stdoutBuffer: Buffer.from(JSON.stringify(bom)) }
    : args[0] === 'rev-parse' ? { ok: true, stdout: 'a'.repeat(40) + '\n' } : { ok: true, stdout: ' M fixture\0', stdoutBuffer: Buffer.from(' M fixture\0') };
  const first = await collectReleaseEvidence(f.root, { runner });
  assert.equal(first.release_approved, false); assert.equal(first.source.dirty, true);
  const bytes = await fs.readFile(path.join(f.root, first.files.sbom));
  assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'), first.sbom_sha256);
  const again = await collectReleaseEvidence(f.root, { runner }); assert.deepEqual(again, first);
  await fs.appendFile(path.join(f.root, first.files.evidence), ' ');
  await assert.rejects(collectReleaseEvidence(f.root, { runner }), /refusing replacement/);
  await fs.rename(path.join(f.root, 'dist/release'), path.join(f.root, 'retained-evidence'));
  await fs.symlink(f.installRoot, path.join(f.root, 'dist/release'));
  await assert.rejects(collectReleaseEvidence(f.root, { runner }), /Symlink/);
  assert.deepEqual(await fs.readdir(f.installRoot), []);
});

test("release evidence rejects version drift and unverifiable Git state without writing sidecars", async (t) => {
  const { collectReleaseEvidence } = await import('../../../scripts/lib/release-evidence.mjs');
  const { fixture: artifactFixture } = await import('../../cli/test/helpers/lifecycle-fixture.mjs');
  const path = await import('node:path'); const f = await artifactFixture(t); const { lock, bom } = fixture();
  await fs.mkdir(path.join(f.root, 'dist')); await fs.cp(f.artifactRoot, path.join(f.root, 'dist/cursor'), { recursive: true });
  await fs.writeFile(path.join(f.root, 'package-lock.json'), JSON.stringify(lock));
  const file = path.join(f.root, 'package.json'); await fs.writeFile(file, '{"name":"fixture","version":"0.3.0"}');
  const runner = async ({ command }) => command === 'npm' ? { ok: true, stdoutBuffer: Buffer.from(JSON.stringify(bom)) } : { ok: false, stdout: '' };
  await assert.rejects(collectReleaseEvidence(f.root, { runner }), /version/);
  await fs.writeFile(file, '{"name":"fixture","version":"0.4.0"}');
  await assert.rejects(collectReleaseEvidence(f.root, { runner }), /revision/);
  await assert.rejects(fs.access(path.join(f.root, 'dist/release')));
});
