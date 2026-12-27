import path from 'path'
import { getAbsolutePath, loadJSONfile } from '../../../util/file-util'

export function loadCheckerIndex(key: 'checkerId' | 'checkerPackId', builtInOnly = false) {
  const file = key === 'checkerId' ? 'resource/checker/checker-config.json' : 'resource/checker/checker-pack-config.json'
  // 内置文件缺失时，查询不能回退到当前项目的同名文件。
  const filename = builtInOnly ? path.resolve(__dirname, '../../../..', file) : getAbsolutePath(file)
  const entries = loadJSONfile(filename)
  const index = new Map<string, any>()
  if (!Array.isArray(entries)) {
    if (builtInOnly) throw new Error(`Expected an array in ${file}`)
    return index
  }
  for (const entry of entries) {
    if (entry[key]) index.set(entry[key], entry)
  }
  return index
}

export function listCheckerPacks() {
  const packs = loadCheckerIndex('checkerPackId', true)
  const checkers = loadCheckerIndex('checkerId', true)
  return [...packs.keys()].sort().map(id => {
    const ids = packs.get(id).checkerIds
    const members = Array.isArray(ids) ? ids.filter(member => checkers.has(member)) : []
    return { id, count: new Set(members).size }
  })
}
