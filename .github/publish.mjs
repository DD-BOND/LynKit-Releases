import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import {
  appendFileSync,
  copyFileSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDistributionRepository } from './release-retention.mjs';

const archive = 'LynKit-windows-x64.zip';
const envelope = 'LynKit-windows-x64.json';
const chunkSize = 48 * 1024 * 1024;
const stable = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const sha = /^[0-9a-f]{40}$/;
const sha256 = (data) => createHash('sha256').update(data).digest('hex');

function readFile(directory, name, limit) {
  const path = join(directory, name);
  const stat = lstatSync(path);
  assert(stat.isFile() && stat.size > 0 && stat.size <= limit, 'Unexpected file: ' + name);
  return readFileSync(path);
}

export function assemble(input, output, tag) {
  assert(lstatSync(input).isDirectory());
  const publication = readFile(input, 'publication.json', 32 * 1024);
  const info = JSON.parse(publication);
  assert(stable.test(info.version) && tag === 'v' + info.version && sha.test(info.revision));
  assert(typeof info.notes === 'string' && info.notes.length <= 20000);
  const rawKey = readFileSync(
    new URL('./windows-update-public-key.txt', import.meta.url),
    'utf8',
  ).trim();
  const key = createPublicKey({
    format: 'jwk',
    key: {
      kty: 'OKP',
      crv: 'Ed25519',
      x: Buffer.from(rawKey, 'base64').toString('base64url'),
    },
  });
  const expectedFiles = ['publication.json'];
  const hashes = {};
  function unpack(name, manifestName, prefix) {
    const signed = readFile(input, manifestName, 4096);
    const packet = JSON.parse(signed);
    const body = Buffer.from(packet.manifest, 'base64');
    assert(
      verify(null, body, key, Buffer.from(packet.signature, 'base64')),
      'Invalid Windows update signature',
    );
    const manifest = JSON.parse(body);
    assert.equal(
      manifest.publicationSha256,
      sha256(publication),
      'Release notes differ from the signed delivery',
    );
    assert(manifest.revision === info.revision && manifest.release.build.version === info.version);
    assert(manifest.release.protocol === 1 && manifest.release.fromGithub === true);
    const { bytes, sha256: expected } = manifest.archive;
    assert(
      Number.isSafeInteger(bytes) &&
        bytes > 0 &&
        bytes <= 200 * 1024 * 1024 &&
        /^[0-9a-f]{64}$/.test(expected),
    );
    const checksumName = name + '.sha256';
    const sum = readFile(input, checksumName, 200);
    assert.equal(sum.toString('ascii').trimEnd(), expected + '  ' + name);
    expectedFiles.push(manifestName, checksumName);
    const digest = createHash('sha256');
    for (let i = 0; i * chunkSize < bytes; i++) {
      const part = prefix + String(i).padStart(2, '0');
      expectedFiles.push(part);
      const chunk = readFile(input, part, chunkSize);
      assert.equal(chunk.length, Math.min(chunkSize, bytes - i * chunkSize));
      digest.update(chunk);
      appendFileSync(join(output, name), chunk);
    }
    assert.equal(digest.digest('hex'), expected, 'Archive differs from the signed manifest');
    writeFileSync(join(output, manifestName), signed);
    writeFileSync(join(output, checksumName), sum);
    hashes[name] = expected;
    hashes[checksumName] = sha256(sum);
    hashes[manifestName] = sha256(signed);
    return manifest;
  }

  const legacy = unpack(archive, envelope, 'archive-');
  if (info.windowsAssetAlias !== undefined || info.brandedArchive !== undefined) {
    assert.equal(info.windowsAssetAlias, 'NashQuant', 'Unapproved Windows asset alias');
    const branded = 'NashQuant-windows-x64.zip';
    const brandedEnvelope = 'NashQuant-windows-x64.json';
    if (info.brandedArchive !== undefined) {
      // Only the archive may differ. Both manifests must sign the same executable and build.
      const current = unpack(branded, brandedEnvelope, 'nashquant-');
      assert.deepEqual(current.archive, info.brandedArchive, 'Unexpected branded archive');
      assert.deepEqual({ ...current, archive: legacy.archive }, legacy, 'Mismatched Windows builds');
    } else {
      // Deliveries from the transition period used identical archives with two public names.
      const sum = Buffer.from(hashes[archive] + '  ' + branded + '\n');
      copyFileSync(join(output, archive), join(output, branded));
      copyFileSync(join(output, envelope), join(output, brandedEnvelope));
      writeFileSync(join(output, branded + '.sha256'), sum);
      hashes[branded] = hashes[archive];
      hashes[brandedEnvelope] = hashes[envelope];
      hashes[branded + '.sha256'] = sha256(sum);
    }
  }
  assert.deepEqual(readdirSync(input).sort(), expectedFiles.sort(), 'Unexpected delivery files');
  return { ...info, hashes };
}

const gh = (...args) =>
  execFileSync('gh', args, {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
const api = (...args) => JSON.parse(gh('api', ...args));
const fields = (data) =>
  Object.entries(data).flatMap(([name, value]) => ['-f', name + '=' + value]);

function listReleases(base) {
  const lines = gh(
    'api',
    '--paginate',
    base + '/releases?per_page=100',
    '--jq',
    '.[] | {id,tag_name,draft,prerelease,body:(.body // ""),author:.author.login} | @json',
  );
  return lines ? lines.split('\n').map((line) => JSON.parse(line)) : [];
}

function compare(a, b) {
  const left = a.split('.').map(BigInt);
  const right = b.split('.').map(BigInt);
  const i = left.findIndex((part, i) => part !== right[i]);
  return i < 0 ? 0 : left[i] > right[i] ? 1 : -1;
}

function publish(input, refName, eventSha, payloadSha, repo) {
  const match = /^incoming\/(v[\d.]+)\/\d+-\d+$/.exec(refName);
  assert(
    match &&
      sha.test(eventSha) &&
      sha.test(payloadSha) &&
      eventSha !== payloadSha &&
      isDistributionRepository(repo, process.env.GITHUB_REPOSITORY_ID),
    'Unexpected delivery identity',
  );
  const namespace = process.env.DELIVERY_NAMESPACE;
  assert(namespace === 'lynkit' || namespace === 'nashquant', 'Unexpected notes namespace');
  const tag = match[1];
  const base = 'repos/' + repo;
  const dir = mkdtempSync(join(tmpdir(), 'nashquant-public-'));
  try {
    const info = assemble(input, dir, tag);
    const marker = '<!-- lynkit-release ' + info.revision + ' -->';
    const releases = listReleases(base);
    const existing = releases.find((r) => r.tag_name === tag);
    if (existing)
      assert(
        existing.body.includes(marker) && existing.author === 'github-actions[bot]',
        'Version belongs to another release',
      );
    const newer = releases.some(
      (r) =>
        !r.draft &&
        !r.prerelease &&
        r.tag_name.startsWith('v') &&
        stable.test(r.tag_name.slice(1)) &&
        compare(r.tag_name.slice(1), info.version) > 0,
    );
    if (!existing || existing.draft) {
      const product = repo === 'DD-BOND/NashQuant-Releases' ? 'NashQuant' : 'LynKit';
      const annotation = (name) => name + ' ' + info.version + ' (' + info.revision + ')';
      const ref = api(base + '/git/matching-refs/tags/' + tag).find(
        (r) => r.ref === 'refs/tags/' + tag,
      );
      if (ref) {
        assert.equal(ref.object.type, 'tag', 'Unrecognized public tag');
        const saved = api(base + '/git/tags/' + ref.object.sha);
        assert(
          saved.tag === tag &&
            ['LynKit', 'NashQuant'].some((name) => saved.message.trimEnd() === annotation(name)) &&
            saved.object.type === 'commit' &&
            saved.object.sha === eventSha,
        );
      } else {
        // GitHub's generated source archives must contain only the distribution repository's main tree.
        const head = eventSha;
        assert(head !== payloadSha && head !== info.revision);
        const object = api(
          '--method',
          'POST',
          base + '/git/tags',
          ...fields({
            tag,
            message: annotation(product),
            object: head,
            type: 'commit',
            'tagger[name]': 'github-actions[bot]',
            'tagger[email]': '41898282+github-actions[bot]@users.noreply.github.com',
          }),
        );
        api(
          '--method',
          'POST',
          base + '/git/refs',
          ...fields({ ref: 'refs/tags/' + tag, sha: object.sha }),
        );
      }
      if (!existing) {
        const notes = join(dir, 'notes.md');
        writeFileSync(
          notes,
          info.notes + '\n\nWindows x64 便携包附带 SHA-256 和签名更新清单。\n\n' + marker + '\n',
        );
        gh(
          'release',
          'create',
          tag,
          '--repo',
          repo,
          '--verify-tag',
          '--draft',
          '--title',
          product + ' ' + info.version,
          '--notes-file',
          notes,
        );
      }
      gh(
        'release',
        'upload',
        tag,
        ...Object.keys(info.hashes).map((name) => join(dir, name)),
        '--repo',
        repo,
        '--clobber',
      );
      const draft = existing || listReleases(base).find((r) => r.tag_name === tag);
      assert(draft?.draft, 'Missing release draft');
      const release = api(base + '/releases/' + draft.id);
      assert(release?.draft, 'Expected a release draft');
      assert.deepEqual(
        release.assets.map((asset) => asset.name).sort(),
        Object.keys(info.hashes).sort(),
        'Unapproved release attachments',
      );
      for (const asset of release.assets) {
        assert(
          Object.hasOwn(info.hashes, asset.name) &&
            asset.state.toLowerCase() === 'uploaded' &&
            asset.digest === 'sha256:' + info.hashes[asset.name],
          'Unverified release attachment: ' + asset.name,
        );
      }
      gh(
        'release',
        'edit',
        tag,
        '--repo',
        repo,
        '--verify-tag',
        '--draft=false',
        '--latest=' + !newer,
      );
    }
    if (!newer) {
      const policy = fileURLToPath(new URL('./release-retention.mjs', import.meta.url));
      execFileSync(process.execPath, [policy, '--apply', tag], { stdio: 'inherit' });
    }
    for (const [ref, expected] of [
      ['heads/' + refName, eventSha],
      ['notes/' + namespace + '/' + refName, payloadSha],
    ]) {
      const current = api(base + '/git/matching-refs/' + ref).find((r) => r.ref === 'refs/' + ref);
      if (current) {
        assert.equal(current.object.sha, expected, 'Delivery ref changed during publication');
        gh('api', '--method', 'DELETE', base + '/git/refs/' + ref);
      }
    }
    console.log('Published https://github.com/' + repo + '/releases/tag/' + tag);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.filename === process.argv[1]) {
  publish(
    process.argv[2],
    process.env.DELIVERY_REF,
    process.env.DELIVERY_SHA,
    process.env.PAYLOAD_SHA,
    process.env.GITHUB_REPOSITORY,
  );
}
