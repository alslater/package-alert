// Regenerate npa.json: how npm-package-arg, which npm uses to read each package
// argument of `npm install`, reads a corpus of arguments built from its own
// branches (URLs, git repositories, paths, archives, aliases, name@spec). Each
// npa.js given is run over the same corpus; nothing is installed or fetched.
//
//     node tests/fixtures/argv_oracles/generate_npa.js LABEL=path/to/npa.js ...
//
// e.g. the npm on PATH's own copy and the upstream default branch's (fetched
// beside it, so it finds the same dependencies):
//     NPA=$(dirname $(dirname $(readlink -f $(which npm))))/node_modules/npm-package-arg/lib
//     node tests/fixtures/argv_oracles/generate_npa.js "npm-$(npm --version)=$NPA/npa.js" "main=$NPA/npa-main.js"
const fs = require('fs')
const path = require('path')

const NAMES = ['lodash', 'Lodash', '@s/x', 'legacy', 'fork']
const SPECS = ['', '@1', '@4.17.20', '@^3', '@latest', '@npm:lodash', '@npm:lodash@1', '@npm:@s/y@^3',
  '@github:a/b', '@a/b', '@git+ssh://git@github.com/a/b.git', '@file:../x', '@./x', '@https://e.org/x.tgz',
  '@x.tgz', '@x.TAR', '@x.tar.zst', '@*', '@.x', '@~/x', '@C:x', '@FILE:x', '@NPM:lodash', '@a\\b',
  '@git+ssh:x', '@link:x', '@v1.0.0', '@>=1 <2', '@LATEST', '@Latest', '@ latest', '@latest ', '@next', '@']
const WHOLE = ['./fork', '../fork', '/abs/fork', '~/fork', 'fork.tgz', 'fork.TGZ', 'fork.tar.gz', 'fork.Tar.Gz',
  'fork.tar', 'fork.tar.zst', 'fork.tzst', 'fork.TZST', 'vendor/fork', 'user/repo', 'github:user/repo',
  'gitlab:u/r', 'bitbucket:u/r', 'gist:abc', 'git:fork', 'git://h.org/r.git', 'git+ssh://git@h.org/r.git',
  'git+https://h.org/r.git', 'git@github.com:org/fork.git', 'https://e.org/fork.tgz', 'http://e.org/x',
  'file:fork', 'file:../fork.tgz', 'link:fork', 'ftp://e.org/f', 'svn:x', 'git+file:///w/r']
const TAILS = ['', '@1', '@old', '@npm:other', '@npm:lodash@1', '#v1', '#semver:^1']

const corpus = new Set()
for (const n of NAMES) for (const s of SPECS) corpus.add(n + s)
for (const w of WHOLE) for (const t of TAILS) corpus.add(w + t)
for (const w of WHOLE) corpus.add('legacy@npm:' + w)

function read (npa, arg) {
  let r
  try {
    r = npa(arg, '/w')
  } catch {
    return null // npm refuses the argument
  }
  const out = { type: r.type, name: r.name || null }
  if (r.type === 'alias') out.sub = { type: r.subSpec.type, name: r.subSpec.name || null }
  // The tag or range a registry spec asks for (a bare name asks for the range '').
  if (r.type === 'tag' || r.type === 'range') out.fetchSpec = r.fetchSpec
  return out
}

const result = { corpus: [...corpus], readings: {} }
for (const given of process.argv.slice(2)) {
  const [label, file] = given.split(/=(.*)/s)
  const npa = require(path.resolve(file))
  result.readings[label] = Object.fromEntries([...corpus].map((a) => [a, read(npa, a)]))
}
fs.writeFileSync(path.join(__dirname, 'npa.json'), JSON.stringify(result, null, 1) + '\n')
