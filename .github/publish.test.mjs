import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { isDistributionRepository } from './release-retention.mjs';

test('only the original public repository can publish under either name', () => {
  for (const repo of ['DD-BOND/LynKit-Releases', 'DD-BOND/NashQuant-Releases']) {
    assert(isDistributionRepository(repo, '1479001346'));
    assert(!isDistributionRepository(repo, '123'));
  }
  assert(!isDistributionRepository('another/NashQuant-Releases', '1479001346'));
});

test('only signed opt-in adds an identical Windows package with its own checksum filename', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'publisher-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const file of ['publish.mjs', 'release-retention.mjs']) {
    copyFileSync(new URL('./' + file, import.meta.url), join(root, file));
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
  writeFileSync(join(root, 'windows-update-public-key.txt'), raw.toString('base64'));
  const { assemble } = await import(pathToFileURL(join(root, 'publish.mjs')).href);
  const sha = (value) => createHash('sha256').update(value).digest('hex');
  const zip = Buffer.from('fixture');
  const input = join(root, 'delivery');
  mkdirSync(input);
  const write = (name, data) => writeFileSync(join(input, name), data);
  write('archive-00', zip);
  write('LynKit-windows-x64.zip.sha256', sha(zip) + '  LynKit-windows-x64.zip\n');
  const revision = 'b'.repeat(40);
  const version = '1.7.7';
  const publication = (windowsAssetAlias) =>
    JSON.stringify({ version, revision, notes: '', windowsAssetAlias });
  const deliver = (alias) => {
    const info = publication(alias);
    write('publication.json', info);
    const body = Buffer.from(
      JSON.stringify({
        revision,
        publicationSha256: sha(info),
        release: { protocol: 1, fromGithub: true, build: { version } },
        archive: { bytes: zip.length, sha256: sha(zip) },
      }),
    );
    write(
      'LynKit-windows-x64.json',
      JSON.stringify({
        manifest: body.toString('base64'),
        signature: sign(null, body, privateKey).toString('base64'),
      }),
    );
  };
  const output = () => mkdtempSync(join(root, 'output-'));
  for (const alias of [undefined, 'NashQuant']) {
    deliver(alias);
    const dir = output();
    const { hashes } = assemble(input, dir, 'v' + version);
    assert.equal(Object.keys(hashes).length, alias ? 6 : 3);
    assert.deepEqual(readdirSync(dir).sort(), Object.keys(hashes).sort());
    for (const [file, digest] of Object.entries(hashes)) {
      assert.equal(sha(readFileSync(join(dir, file))), digest);
    }
    for (const name of alias ? ['LynKit', 'NashQuant'] : ['LynKit']) {
      const base = name + '-windows-x64';
      assert.deepEqual(readFileSync(join(dir, base + '.zip')), zip);
      assert.deepEqual(
        readFileSync(join(dir, base + '.json')),
        readFileSync(join(input, 'LynKit-windows-x64.json')),
      );
      assert.equal(
        readFileSync(join(dir, base + '.zip.sha256'), 'utf8'),
        sha(zip) + '  ' + base + '.zip\n',
      );
    }
  }
  write('publication.json', publication(undefined));
  assert.throws(() => assemble(input, output(), 'v' + version), /differ from the signed delivery/);
  deliver('../other');
  assert.throws(() => assemble(input, output(), 'v' + version), /Unapproved Windows asset alias/);
});
