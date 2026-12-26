import * as path from 'node:path'
import type { EntryPoint, EntryPointRuleConfig } from '../../../engine/analyzer/common/entrypoint/entrypoint'
import pythonEntryPoint from '../../../engine/analyzer/python/common/entrypoint-collector/python-entrypoint'
import type { PythonFiles } from '../../../engine/analyzer/python/starlette/entrypoint-collector/module-index'
import { findStarletteEntryPoints } from '../../../engine/analyzer/python/starlette/entrypoint-collector/starlette-entrypoint'
import { ENGIN_START_FUNCALL } from '../../../util/constant'
import { extractRelativePath } from '../../../util/file-util'

import CheckerBase = require('../../common/checker')

// The CommonJS base class does not export a TypeScript constructor type.
const Checker = CheckerBase as new (
  manager: unknown,
  id: string
) => {
  checkerRuleConfigContent: { entrypoints?: EntryPointRuleConfig[] }
  getCheckerId(): string
}

interface PythonAnalyzer {
  topScope: { context: { files: PythonFiles; modules: unknown } }
  entryPoints: EntryPoint[]
  options: { maindir: string; entryPointMode?: string }
}

type Lookup = Parameters<typeof findStarletteEntryPoints>[2]

const customEntries = (rules: EntryPointRuleConfig[], lookup: Lookup): EntryPoint[] => {
  const entries: EntryPoint[] = []
  for (const rule of rules) {
    if (!rule.filePath || !rule.functionName) continue
    const filePath = `/${rule.filePath.replace(/^[/\\]+/, '').replace(/[/\\]/g, path.sep)}`
    for (const fn of lookup(filePath, rule.functionName) || []) {
      const loc = fn.ast?.node?.loc
      if (rule.funcLocStart != null && loc?.start?.line !== rule.funcLocStart) continue
      if (rule.funcLocEnd != null && loc?.end?.line !== rule.funcLocEnd) continue
      entries.push({ ...rule, filePath, type: ENGIN_START_FUNCALL, entryPointSymVal: fn })
    }
  }
  return entries
}

/** Start the Python call graph at registered Starlette HTTP handlers. */
class StarletteEntryPointChecker extends Checker {
  /**
   * The checker ID also selects the user's entry point rules.
   * @param manager Result manager supplied by the analyzer.
   */
  constructor(manager: unknown) {
    super(manager, 'starlette-entrypoint-collect-checker')
  }

  /**
   * Add custom entries first so a route for the same handler keeps the user's settings.
   * @param analyzer Python analyzer after module resolution.
   */
  triggerAtStartOfAnalyze(analyzer: PythonAnalyzer): void {
    const { files, modules } = analyzer.topScope.context
    const { maindir, entryPointMode } = analyzer.options
    const index = pythonEntryPoint.buildFclosIndex(modules, maindir, extractRelativePath)
    const lookup: Lookup = (file, name) => pythonEntryPoint.lookupFclos(index, file, name)
    const configured = this.checkerRuleConfigContent.entrypoints
    const candidates =
      entryPointMode !== 'SELF_COLLECT' && Array.isArray(configured) ? customEntries(configured, lookup) : []
    if (entryPointMode !== 'ONLY_CUSTOM') {
      for (const entry of findStarletteEntryPoints(files, maindir, lookup)) candidates.push(entry)
    }
    const seen = new Set(analyzer.entryPoints.map((entry) => entry.entryPointSymVal))
    for (const entry of candidates) {
      if (!entry.entryPointSymVal || seen.has(entry.entryPointSymVal)) continue
      seen.add(entry.entryPointSymVal)
      analyzer.entryPoints.push(entry)
    }
  }
}

export = StarletteEntryPointChecker
