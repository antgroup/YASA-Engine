const path = require('path')
const fs = require('fs')
const simpleGit = require('simple-git')
const logger = require('../src/util/logger')(__filename)
const { handleException } = require('../src/engine/analyzer/common/exception-handler')
const git = simpleGit()
const BENCHMARKS_DIR = './benchmarks'
const XAST_JS_BENCHMARK = 'jsbenchmark'

function checkBenchmarkReady(rootDir, benchmarkRepoSet) {
  const allRepoReady = []
  for (let key in benchmarkRepoSet) {
    const repoUrl = benchmarkRepoSet[key]
    const targetDir = path.resolve(__dirname, rootDir, key)
    if (fs.existsSync(targetDir)) {
      fs.rmSync(targetDir, { recursive: true })
    }
    fs.mkdirSync(targetDir, { recursive: true })
    let repoRes = cloneRepo(repoUrl, targetDir)
    allRepoReady.push(repoRes)
  }
  return allRepoReady.length > 0 && allRepoReady.every((ready) => ready)
}

function cloneRepo(gitRepoUrl, targetDir) {
  // 确保目标目录存在
  const absoluteTargetDir = path.resolve(targetDir)
  let done = true
  try {
    git.clone(gitRepoUrl, absoluteTargetDir)
    logger.info(`仓库克隆成功！！！仓库:${gitRepoUrl} 已克隆至 ${targetDir}`)
  } catch (e) {
    done = false
    handleException(
      e,
      `克隆仓库:${gitRepoUrl}失败, 请手动克隆至 ${targetDir} 错误信息${e}`,
      `克隆仓库:${gitRepoUrl}失败, 请手动克隆至 ${targetDir} 错误信息${e}`
    )
  }
  return done
}

function recordFindingStr() {
  let resStr = ''

  function append(...args) {
    let argStr = args.map((arg) => {
      return arg ? (typeof arg === 'object' ? JSON.stringify(arg) : arg.toString()) : String(arg)
    })
    resStr = resStr.concat(...argStr).concat('\n')
  }

  function printAndAppend(...args) {
    logger.info(...args)
    append(...args)
  }
  function getRawResult() {
    return resStr
  }

  function getFormatResult() {
    // 重新合并成一个字符串,并去除首位空格
    return resStr
      .split('\n')
      .map((line) => line.trimEnd())
      .join('\n')
      .trim()
  }

  function clearResult() {
    resStr = ''
  }

  return {
    append,
    printAndAppend,
    getRawResult,
    getFormatResult,
    clearResult,
  }
}

function readExpectRes(expectResPath) {
  let res = ''
  if (fs.existsSync(expectResPath) && path.extname(expectResPath) === '.result') {
    try {
      res = fs.readFileSync(expectResPath)
    } catch (e) {
      handleException(e, `fail to read back up ${expectResPath}`, `fail to read back up ${expectResPath}`)
      res = ''
    }
  }
  return res.toString()
}

// 工作区可能将 .result 转为 CRLF，而运行时的输出使用 LF。
function splitBenchmarkResult(text) {
  const chains = text.replace(/\r\n/g, '\n').split(/-+\s+\d+:\s+\w+-+\s/g).slice(1)
  const last = chains.length - 1
  if (last < 0) return { chains }

  // 未输出统计段时保留最后一条记录，不把缺失的统计段当作空键。
  const footer = /^={5,}[ \t]*\n[ \t]*(#[^:\n]+):[ \t]*(\d+)[ \t]*\n={5,}\s*$/m.exec(chains[last])
  if (!footer) return { chains }
  chains[last] = chains[last].slice(0, footer.index)
  return { chains, count: [footer[1], footer[2]] }
}

function resolveFindingResult(resTxt) {
  let resMap = new Map()

  if (!resTxt || typeof resTxt !== 'string' || resTxt === '') return resMap

  const entrypointRegex = /^entrypoint:\s*\{.*\}/m
  const { chains, count } = splitBenchmarkResult(resTxt)
  for (const chain of chains) {
    resMap.set(getEntryPointName(chain, resMap), chain)
  }
  if (count) resMap.set(count[0], count[1])

  function getEntryPointName(chain, resMap) {
    const matches = entrypointRegex.exec(chain)
    if (matches) {
      let entrypointStr = Array.isArray(matches) ? matches[0] : ''
      let entrypointFormat = entrypointStr.replaceAll('\n', '').replaceAll('entrypoint:', '')
      try {
        let entrypoint = JSON.parse(entrypointFormat)
        if (entrypoint) {
          let i = 0
          let entrypointKey = entrypointFormat
          const baseKey = `${entrypoint?.filePath}-${entrypoint?.functionName}-${entrypoint?.attribute}`
          do {
            entrypointKey = `${baseKey}-${i++}`
          } while (resMap.has(entrypointKey))
          return entrypointKey
        }
        return entrypointFormat
      } catch (e) {
        handleException(
          e,
          `Exception in getEntryPointName JSON.parse: ${e.toString()}\nentrypointFormat: ${entrypointFormat}`,
          `Exception in getEntryPointName JSON.parse: ${e.toString()}\nentrypointFormat: ${entrypointFormat}`
        )
      }
    }
  }
  return resMap
}

function resolveTestFindingResult(resTxt) {
  let resMap = new Map()

  if (!resTxt || typeof resTxt !== 'string' || resTxt === '') return resMap

  const { chains, count } = splitBenchmarkResult(resTxt)
  for (const chain of chains) {
    const testFileName = getTestFileName(chain)
    if (!resMap.has(testFileName)) resMap.set(testFileName, [])
    resMap.get(testFileName).push(chain)
  }
  if (count) resMap.set(count[0], count[1])

  function getTestFileName(chain) {
    const regex = /File:[^\s]+\.py/g
    const match = chain.match(regex)
    return match[0].replace('File:', '')
  }
  return resMap
}

module.exports = {
  recordFindingStr,
  readExpectRes,
  resolveFindingResult,
  BENCHMARKS_DIR,
  XAST_JS_BENCHMARK,
  resolveTestFindingResult,
  checkBenchmarkReady,
}
