#!/usr/bin/env node
import * as path from 'path'
import {
  formatValidationReport,
  validateRuleConfigPath,
  type RuleConfigValidationResult,
  type ValidateRuleConfigOptions,
} from '../util/rule-config-validator'

export interface CliArgs {
  targets: string[]
  strictWarnings: boolean
  strictCheckerIds: boolean
  json: boolean
  checkerConfigPath?: string
  showHelp: boolean
  errors: string[]
}

/**
 * 解析 validate-rules CLI 命令行参数，严格校验未知选项与缺值选项
 * @param argv 命令行参数列表（不含 node 与脚本路径）
 * @returns {CliArgs} 解析后的参数及错误列表
 */
export function parseCliArgs(argv: string[]): CliArgs {
  const parsed: CliArgs = {
    targets: [],
    strictWarnings: false,
    strictCheckerIds: false,
    json: false,
    showHelp: false,
    errors: [],
  }

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--help' || arg === '-h') {
      parsed.showHelp = true
    } else if (arg === '--strict') {
      parsed.strictWarnings = true
    } else if (arg === '--strict-checkers') {
      parsed.strictCheckerIds = true
    } else if (arg === '--json') {
      parsed.json = true
    } else if (arg === '--checker-config') {
      const next = argv[i + 1]
      if (!next || next.startsWith('-')) {
        parsed.errors.push('Option "--checker-config" requires a file path argument.')
      } else {
        parsed.checkerConfigPath = next
        i += 1
      }
    } else if (arg.startsWith('--checker-config=')) {
      const val = arg.slice('--checker-config='.length).trim()
      if (!val) {
        parsed.errors.push('Option "--checker-config" requires a non-empty file path argument.')
      } else {
        parsed.checkerConfigPath = val
      }
    } else if (arg.startsWith('-')) {
      parsed.errors.push(`Unknown option: "${arg}".`)
    } else {
      parsed.targets.push(arg)
    }
  }

  if (parsed.targets.length === 0 && parsed.errors.length === 0) {
    parsed.targets.push(path.resolve(__dirname, '../../resource/example-rule-config'))
  }
  return parsed
}

/**
 * 打印 validate-rules CLI 使用说明
 */
function printUsage(): void {
  const usage = [
    'Usage: npx tsx src/cli/validate-rules.ts [options] [file-or-dir ...]',
    '',
    'Static health validator for YASA RuleConfig JSON files.',
    'Defaults to validating resource/example-rule-config when no target is provided.',
    '',
    'Options:',
    '  --strict                   Fail (exit 1) if any warnings are reported',
    '  --strict-checkers          Treat partially unknown checkerIds as errors',
    '  --checker-config <path>    Custom path to checker-config.json',
    '  --json                     Emit machine-readable JSON validation report',
    '  -h, --help                 Show this help message',
  ].join('\n')
  process.stdout.write(`${usage}\n`)
}

/**
 * 执行 RuleConfig 静态健康检查 CLI 入口
 * @param argv 命令行参数列表
 * @returns {number} 进程退出码（0 表示通过，1 表示存在错误或参数非法/未找到文件）
 */
export function runValidateRulesCli(argv: string[]): number {
  const args = parseCliArgs(argv)
  if (args.showHelp) {
    printUsage()
    return 0
  }

  if (args.errors.length > 0) {
    for (const err of args.errors) {
      process.stderr.write(`Error: ${err}\n`)
    }
    process.stderr.write('Run with --help to see supported options.\n')
    return 1
  }

  const options: ValidateRuleConfigOptions = {
    strictWarnings: args.strictWarnings,
    strictCheckerIds: args.strictCheckerIds,
    checkerConfigPath: args.checkerConfigPath,
  }

  const allResults: RuleConfigValidationResult[] = []
  for (const target of args.targets) {
    allResults.push(...validateRuleConfigPath(target, options))
  }

  if (allResults.length === 0) {
    const emptyMsg = `No .json rule config files found under ${args.targets.join(', ')}`
    if (args.json) {
      process.stdout.write(
        `${JSON.stringify({ valid: false, totalFiles: 0, totalErrors: 0, totalWarnings: 0, message: emptyMsg, results: [] }, null, 2)}\n`
      )
    } else {
      process.stderr.write(`${emptyMsg}\n`)
    }
    return 1
  }

  const report = formatValidationReport(allResults, { json: args.json, verbose: true })
  process.stdout.write(`${report}\n`)

  const allValid = allResults.every((r) => r.valid)
  return allValid ? 0 : 1
}

if (require.main === module) {
  const exitCode = runValidateRulesCli(process.argv.slice(2))
  process.exit(exitCode)
}
