// Closed trial only. npm ci retrieves each package by SHA-512 from an
// otherwise empty private cache. No package is imported while seeding.
const fs = require('node:fs')
const path = require('node:path')
const npm = path.dirname(path.dirname(fs.realpathSync(process.argv[2])))
const cache = require(path.join(npm, 'node_modules', 'cacache'))
const dir = path.resolve('cache', '_cacache')

async function seed() {
  for (const {integrity, data} of JSON.parse(fs.readFileSync(0, 'utf8'))) {
    const actual = await cache.put(dir, integrity, Buffer.from(data, 'base64'), {integrity})
    if (actual.toString() !== integrity) throw new Error('content mismatch')
  }
}

seed().catch(() => { process.exitCode = 1 })
