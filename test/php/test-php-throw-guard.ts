/**
 * PHP 分析器里，if 分支内的 throw 只终止当前分支，if 之后的语句仍要分析。
 *
 * processIfStatement 对没有 else 的 if 原来把分支里的 throw 信号传播到外层块，后面的语句就全被跳过。
 * Symfony / Laravel 控制器的 action 几乎都以 if (!$x) { throw ... } 守卫开头，真正的 sink 在守卫之后，
 * Pimcore CVE-2023-30855 的 createCsvAction 里 fopen($exportFile, 'a') 就因此没有报出。
 * 条件为假的路径会顺序执行到 if 之后，所以 throw 信号不应该传播（有 else 时已经是两个分支都 throw 才传播）。
 */
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it, after } from 'mocha'
import * as assert from 'assert'

const { execute } = require('../../src/interface/starter')

type SarifResult = {
  entrypoint?: { functionName?: string; attribute?: string }
  sinkInfo?: { sinkRule?: string }
  locations?: Array<{ physicalLocation?: { region?: { startLine?: number } } }>
}

describe('if 分支里的 throw 不跳过 if 之后的语句', function () {
  this.timeout(120000)
  const reportDirs: string[] = []
  after(() => {
    reportDirs.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }))
  })

  const SOURCE = `<?php

namespace App\\Controller;

use Symfony\\Bundle\\FrameworkBundle\\Controller\\Controller;
use Symfony\\Component\\HttpFoundation\\Request;

class ExportController extends Controller
{
    public function createCsvAction(Request $request)
    {
        $exportFile = $request->get('file');
        if (!$exportFile) {
            throw $this->createNotFoundException('no file');
        }
        $fp = fopen($exportFile, 'a');
        return $fp;
    }

    public function throwFirstAction(Request $request)
    {
        $name = $request->get('name');
        throw new \\Exception($name);
        $fp = fopen($name, 'a');
        return $fp;
    }

    public function plainAction(Request $request)
    {
        $name = $request->get('name');
        $fp = fopen($name, 'a');
        return $fp;
    }
}
`

  it('守卫之后的 fopen 能报出，函数顶层 throw 之后的语句仍然不可达', async () => {
    const sourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-throw-guard-src-'))
    fs.writeFileSync(path.join(sourceDir, 'ExportController.php'), SOURCE)
    const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-php-throw-guard-report-'))
    reportDirs.push(reportDir)

    await execute(
      null,
      [
        sourceDir,
        '--language',
        'php',
        '--checkerPackIds',
        'taint-flow-php-default',
        '--ruleConfigFile',
        path.join(__dirname, '../../resource/example-rule-config/rule_config_php.json'),
        '--report',
        reportDir,
        '--uastSDKPath',
        path.join(__dirname, '../../deps'),
        '--workerCount',
        '1',
      ],
      () => {}
    )
    fs.rmSync(sourceDir, { recursive: true, force: true })

    const sarif = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')) as {
      runs?: Array<{ results?: SarifResult[] }>
    }
    const results = sarif.runs?.flatMap((run) => run.results ?? []) ?? []
    const summarize = (result: SarifResult): string =>
      `${result.entrypoint?.functionName}:${result.sinkInfo?.sinkRule}@${result.locations?.[0]?.physicalLocation?.region?.startLine}`
    assert.deepStrictEqual(
      results.map(summarize).sort(),
      ['createCsvAction:fopen@16', 'plainAction:fopen@31'],
      '修复前 createCsvAction 在 throw 守卫之后的 fopen 不会报出；throwFirstAction 顶层 throw 之后的 fopen 两种情况下都不可达'
    )
  })
})
