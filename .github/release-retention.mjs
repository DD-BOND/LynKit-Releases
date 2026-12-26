import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// Both slugs refer to one repository. A new project reusing the old name is not a publisher.
export function isDistributionRepository(repo, id) {
  return (
    id === '1479001346' &&
    (repo === 'DD-BOND/LynKit-Releases' || repo === 'DD-BOND/NashQuant-Releases')
  );
}

const stable = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

export function retentionPlan(releases) {
  const versions = releases
    .filter((r) => !r.draft && !r.prerelease && stable.test(r.tag_name))
    .map((r) => ({ release: r, parts: r.tag_name.slice(1).split('.').map(BigInt) }));
  const compare = (a, b) => (a === b ? 0 : a > b ? -1 : 1);
  versions.sort(
    (a, b) =>
      compare(a.parts[0], b.parts[0]) ||
      compare(a.parts[1], b.parts[1]) ||
      compare(a.parts[2], b.parts[2]),
  );
  const keep = [],
    remove = [];
  const majors = new Set(),
    minors = new Set();
  const newest = versions[0]?.parts;
  let patches = 0;
  for (const {
    release,
    parts: [major, minor],
  } of versions) {
    let retain;
    if (major !== newest[0]) retain = !majors.has(major) && majors.size < 5;
    else if (minor !== newest[1]) retain = !minors.has(minor) && minors.size < 5;
    else retain = ++patches <= 5;
    majors.add(major);
    if (major === newest[0]) minors.add(minor);
    (retain ? keep : remove).push(release);
  }
  return { keep, remove };
}

/** Delete only stable Release records by numeric ID. Tags remain the version ledger. */
export async function pruneReleases(request, apply, expectedLatest) {
  const entries = [];
  for (let page = 1; ; page++) {
    const batch = await request('releases?per_page=100&page=' + page);
    entries.push(...batch);
    if (batch.length < 100) break;
  }
  const { keep, remove } = retentionPlan(entries);
  const tags = (rs) => rs.map((r) => r.tag_name);
  console.log(JSON.stringify({ keep: tags(keep), remove: tags(remove) }));
  if (!apply || !remove.length) return;
  const latest = await request('releases/latest');
  assert(
    keep[0]?.tag_name === expectedLatest && latest.tag_name === expectedLatest,
    'Latest release changed; replan retention',
  );
  for (const record of remove.reverse()) {
    assert(Number.isSafeInteger(record.id) && record.id > 0);
    const path = 'releases/' + record.id;
    const current = await request(path);
    assert(current.tag_name === record.tag_name && !current.draft && !current.prerelease);
    await request(path, 'DELETE');
    console.log('Removed Release ' + record.tag_name);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [mode, tag] = process.argv.slice(2);
  const repo = process.env.GITHUB_REPOSITORY;
  const id = process.env.GITHUB_REPOSITORY_ID;
  assert(
    isDistributionRepository(repo, id) ||
      ['DD-BOND/LynKit', 'DD-BOND/NashQuant'].includes(repo),
  );
  assert(mode === '--plan' || (mode === '--apply' && stable.test(tag)));
  const request = async (path, method = 'GET') => {
    const response = await fetch('https://api.github.com/repos/' + repo + '/' + path, {
      method,
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: {
        Authorization: 'Bearer ' + process.env.GH_TOKEN,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    });
    assert(response.ok, method + ' ' + path + ' HTTP ' + response.status);
    return response.status === 204 ? undefined : response.json();
  };
  await pruneReleases(request, mode === '--apply', tag);
}
