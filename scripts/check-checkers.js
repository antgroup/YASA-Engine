// Validate the two source catalogs without importing checker implementations.
const fs = require('node:fs')
const path = require('node:path')

const root = path.resolve(process.argv[2] ?? path.join(__dirname, '..'))
const checkerFile = 'checker-config.json'
const packFile = 'checker-pack-config.json'
const errors = []

function readCatalog(file) {
  const target = path.join(root, 'resource', 'checker', file)
  try {
    const rows = JSON.parse(fs.readFileSync(target, 'utf8'))
    if (Array.isArray(rows) && rows.length) return rows
    errors.push(`${file}: expected a non-empty array`)
  } catch (error) {
    errors.push(`${file}: cannot read JSON (${error.message})`)
  }
  return []
}

function validText(value) {
  return typeof value === 'string' && value.trim().length > 0 && value.trim() === value
}

function indexCatalog(file, field, visit) {
  const ids = new Map()
  readCatalog(file).forEach((row, index) => {
    const at = `${file}[${index}]`
    const id = row?.[field]
    if (!validText(id)) {
      errors.push(`${at}: expected a non-blank ${field} without surrounding whitespace`)
      return
    }
    if (ids.has(id)) {
      errors.push(`${at}: duplicate ${field} "${id}" (first at index ${ids.get(id)})`)
    } else {
      ids.set(id, index)
    }
    visit(row, `${at} (${id})`)
  })
  return ids
}

function checkSource({ checkerPath }, at) {
  const src = path.join(root, 'src')
  if (validText(checkerPath) && !path.isAbsolute(checkerPath)) {
    const file = path.resolve(src, checkerPath)
    if (file.startsWith(src + path.sep)) {
      try {
        if (fs.statSync(file).isFile()) return
      } catch (error) {
        errors.push(`${at}: cannot read checkerPath "${checkerPath}" (${error.code})`)
        return
      }
    }
  }
  errors.push(`${at}: checkerPath must name a file relative to src, got ${JSON.stringify(checkerPath)}`)
}

const checkers = indexCatalog(checkerFile, 'checkerId', checkSource)
const packs = indexCatalog(packFile, 'checkerPackId', ({ checkerIds }, at) => {
  if (!Array.isArray(checkerIds)) {
    errors.push(`${at}: expected checkerIds to be an array`)
    return
  }
  const seen = new Set()
  checkerIds.forEach((id, index) => {
    const member = `${at}.checkerIds[${index}]`
    if (!validText(id)) {
      errors.push(`${member}: invalid checker ID`)
    } else if (seen.has(id)) {
      errors.push(`${member}: duplicate checker "${id}"`)
    } else if (!checkers.has(id)) {
      errors.push(`${member}: unknown checker "${id}"`)
    }
    seen.add(id)
  })
})

if (errors.length) {
  console.error(errors.join('\n'))
  process.exitCode = 1
} else {
  console.log(`Checked ${checkers.size} checkers, ${packs.size} packs`)
}
