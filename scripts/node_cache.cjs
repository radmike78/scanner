// Seed a private, job-local offline index with approved metadata only.
// npm 11 bundles cacache. Never load modules from the submitted project.
const fs = require('node:fs')
const path = require('node:path')
const npm = path.dirname(path.dirname(fs.realpathSync(process.argv[2])))
const cache = require(path.join(npm, 'node_modules', 'cacache'))
const dir = path.resolve('cache', '_cacache')

async function seed() {
  for (const doc of JSON.parse(fs.readFileSync(0, 'utf8'))) {
    const {name, version} = doc
    const url = 'https://registry.npmjs.org/' + name.replace('/', '%2f')
    const payload = Buffer.from(JSON.stringify({
      name, 'dist-tags': {latest: version}, versions: {[version]: doc}
    }))
    for (const accept of ['application/json', 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*']) {
      const metadata = {url, time: Date.now(), reqHeaders: {accept},
        resHeaders: {'content-type': 'application/json', 'cache-control': 'public, max-age=3600'}}
      await cache.put(dir, 'make-fetch-happen:request-cache:' + url, payload, {metadata})
    }
  }
}

seed().catch(() => { process.exitCode = 1 })
