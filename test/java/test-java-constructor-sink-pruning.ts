import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { describe, it } from 'mocha'
import TypeRelatedInfoResolver from '../../src/resolver/common/type-related-info-resolver'
import JavaTypeRelatedInfoResolver from '../../src/resolver/java/java-type-related-info-resolver'
import type { Invocation } from '../../src/resolver/common/value/invocation'

const JavaAnalyzer = require('../../src/engine/analyzer/java/common/java-analyzer')
const { checkInvocationMatchSink } = require('../../src/checker/taint/common-kit/sink-util')
const { parseSingleFile } = require('../../src/engine/parser/java/java-ast-builder')

const repoRoot = path.resolve(__dirname, '../..')
const artifacts = path.join(repoRoot, 'logs/pr47-validation-artifacts')
const identifier = (name: string) => ({ type: 'Identifier', name })

function invocation(calleeType: string, fsig = calleeType.split('.').pop()!, type = 'NewExpression'): Invocation {
  return {
    callSiteLiteral: calleeType,
    calleeType,
    fsig,
    argTypes: [],
    callSite: { type },
    fromScope: undefined,
    fromScopeAst: undefined,
    toScope: undefined,
    toScopeAst: undefined,
  }
}

describe('Java constructor sink pruning', function () {
  describe('enclosing function invocation scope', () => {
    for (const Resolver of [TypeRelatedInfoResolver, JavaTypeRelatedInfoResolver]) {
      for (const block of ['if', 'try', 'for', 'while', 'inner']) {
        it(`${Resolver.name} records a project constructor inside ${block} on the function`, () => {
          const resolver = new Resolver()
          const ctorAst = { type: 'FunctionDefinition', parameters: [] }
          const ctor = { vtype: 'fclos', sid: '_CTOR_' }
          const owner = { vtype: 'class', logicalQid: 'demo.SafeHelper' }
          resolver.getMemberValueNoCreate = (_scope: unknown, node: { name?: string }) =>
            node.name === '_CTOR_' ? ctor : owner
          resolver.findMatchedFuncDef = () => ctorAst

          const functionScope = { vtype: 'fclos', invocationMap: new Map() }
          const blockScope = { vtype: 'scope', sid: block, parent: functionScope }
          const innerScope = { vtype: 'scope', parent: blockScope }
          const node = {
            type: 'NewExpression',
            callee: identifier('SafeHelper'),
            arguments: [],
            _meta: { nodehash: `${Resolver.name}-${block}` },
          }
          resolver.resolveNewExpression({}, innerScope, node, { nodeScope: functionScope, nodeScopeAst: ctorAst })

          const calls = functionScope.invocationMap.get(node._meta.nodehash)
          assert.strictEqual(calls?.length, 1)
          assert.strictEqual(calls[0].toScope, ctor)
          assert.strictEqual(calls[0].fromScope, functionScope)
          assert.deepStrictEqual(JavaAnalyzer.prototype.findNodeInvocations.call({}, innerScope, node), calls)
          assert.strictEqual(Object.prototype.hasOwnProperty.call(innerScope, 'invocationMap'), false)
        })
      }
    }
  })

  describe('Java constructor type resolution', () => {
    const cases = [
      {
        name: 'explicit external import',
        imports: 'import java.io.FileInputStream;',
        callee: 'FileInputStream',
        expected: 'java.io.FileInputStream',
      },
      { name: 'wildcard external import', imports: 'import java.net.*;', callee: 'URL', expected: 'java.net.URL' },
      {
        name: 'implicit java.lang import',
        imports: '',
        callee: 'ProcessBuilder',
        expected: 'java.lang.ProcessBuilder',
      },
      {
        name: 'implicit java.lang with another wildcard',
        imports: 'import java.util.*;',
        callee: 'ProcessBuilder',
        expected: 'java.lang.ProcessBuilder',
      },
      {
        name: 'explicit import before java.lang',
        imports: 'import custom.ProcessBuilder;',
        callee: 'ProcessBuilder',
        expected: 'custom.ProcessBuilder',
      },
      {
        name: 'explicit import before wildcard',
        imports: 'import java.io.*; import custom.FileInputStream;',
        callee: 'FileInputStream',
        expected: 'custom.FileInputStream',
      },
      {
        name: 'ambiguous wildcards remain unresolved',
        imports: 'import first.*; import second.*;',
        callee: 'External',
        expected: 'External',
      },
      { name: 'unknown class remains unresolved', imports: '', callee: 'External', expected: 'External' },
      {
        name: 'qualified constructor stays qualified',
        imports: 'import custom.FileInputStream;',
        callee: 'java.io.FileInputStream',
        expected: 'java.io.FileInputStream',
      },
      { name: 'safe java.lang constructor', imports: '', callee: 'StringBuilder', expected: 'java.lang.StringBuilder' },
    ]
    for (const test of cases) {
      it(test.name, () => {
        const resolver = new JavaTypeRelatedInfoResolver()
        resolver.getMemberValueNoCreate = () => undefined
        const ast = parseSingleFile(`package demo; ${test.imports} class Demo {}`, { sourcefile: '/demo/Demo.java' })
        const functionScope = { invocationMap: new Map(), parent: { fileScope: { ast: { node: ast } } } }
        const scope = { parent: { parent: functionScope } }
        const node = {
          type: 'NewExpression',
          callee: identifier(test.callee),
          arguments: [],
          _meta: { nodehash: test.name },
        }
        const results = resolver.resolveNewExpression({}, scope, node, { nodeScope: functionScope })
        assert.strictEqual(functionScope.invocationMap.get(test.name)[0].calleeType, test.expected)
        assert.strictEqual(results[0].type, test.expected)
        assert.strictEqual(results[0].valueDefScopeType, test.expected)
      })
    }

    it('uses a known class to disambiguate wildcard imports', () => {
      const resolver = new JavaTypeRelatedInfoResolver()
      resolver.getMemberValueNoCreate = () => undefined
      const ast = parseSingleFile('import first.*; import second.*; class Demo {}', { sourcefile: '/Demo.java' })
      const scope = { invocationMap: new Map(), scope: { fileScope: { ast: { node: ast } } } }
      const node = {
        type: 'NewExpression',
        callee: identifier('External'),
        arguments: [],
        _meta: { nodehash: 'known' },
      }
      resolver.resolveNewExpression({ classMap: new Map([['second.External', 'uuid']]) }, scope, node, {
        nodeScope: scope,
      })
      assert.strictEqual(scope.invocationMap.get('known')[0].calleeType, 'second.External')
    })
  })

  describe('constructor sink matching', () => {
    const resolver = new JavaTypeRelatedInfoResolver()
    for (const [simpleName, fqn] of [
      ['ProcessBuilder', 'java.lang.ProcessBuilder'],
      ['FileInputStream', 'java.io.FileInputStream'],
      ['URL', 'java.net.URL'],
    ]) {
      for (const actual of [fqn, simpleName]) {
        for (const signature of [simpleName, '_CTOR_']) {
          it(`matches ${actual} against ${fqn}.${signature}`, () => {
            assert.strictEqual(
              checkInvocationMatchSink(invocation(actual), { calleeType: fqn, fsig: signature }, resolver),
              true
            )
          })
        }
      }
    }

    it('matches a project _CTOR_ invocation with a simple-name sink', () => {
      assert.strictEqual(
        checkInvocationMatchSink(
          invocation('demo.Helper', '_CTOR_'),
          { calleeType: 'demo.Helper', fsig: 'Helper' },
          resolver
        ),
        true
      )
    })

    it('matches an untyped _CTOR_ sink only for constructor calls', () => {
      assert.strictEqual(
        checkInvocationMatchSink(invocation('java.lang.ProcessBuilder'), { fsig: '_CTOR_' }, resolver),
        true
      )
      assert.strictEqual(
        checkInvocationMatchSink(
          invocation('java.lang.ProcessBuilder', 'start', 'CallExpression'),
          { fsig: '_CTOR_' },
          resolver
        ),
        false
      )
    })

    for (const actual of [
      'ArrayList',
      'java.util.ArrayList',
      'StringBuilder',
      'java.lang.StringBuilder',
      'custom.ProcessBuilder',
    ]) {
      it(`rejects unrelated constructor ${actual}`, () => {
        assert.strictEqual(
          checkInvocationMatchSink(
            invocation(actual),
            { calleeType: 'java.lang.ProcessBuilder', fsig: '_CTOR_' },
            resolver
          ),
          false
        )
      })
    }

    it('does not match a known project constructor by an unresolved short-name fallback', () => {
      const call = { ...invocation('ProcessBuilder'), toScope: { vtype: 'fclos' } }
      assert.strictEqual(
        checkInvocationMatchSink(call, { calleeType: 'java.lang.ProcessBuilder', fsig: 'ProcessBuilder' }, resolver),
        false
      )
    })

    it('does not match constructors to ordinary methods on the same type', () => {
      assert.strictEqual(
        checkInvocationMatchSink(
          invocation('java.net.URL'),
          { calleeType: 'java.net.URL', fsig: 'openConnection' },
          resolver
        ),
        false
      )
    })

    it('does not relax short-name matching for non-constructor calls', () => {
      assert.strictEqual(
        checkInvocationMatchSink(
          invocation('ProcessBuilder', 'start', 'CallExpression'),
          { calleeType: 'java.lang.ProcessBuilder', fsig: 'start' },
          resolver
        ),
        false
      )
      assert.strictEqual(
        checkInvocationMatchSink(
          invocation('ProcessBuilder', 'ProcessBuilder', 'CallExpression'),
          { calleeType: 'java.lang.ProcessBuilder', fsig: 'ProcessBuilder' },
          resolver
        ),
        false
      )
      assert.strictEqual(
        checkInvocationMatchSink(
          invocation('java.lang.ProcessBuilder', 'start', 'CallExpression'),
          { calleeType: 'java.lang.ProcessBuilder', fsig: 'start' },
          resolver
        ),
        true
      )
    })

    it('rejects missing signatures', () => {
      assert.strictEqual(
        checkInvocationMatchSink(invocation('ProcessBuilder'), { calleeType: 'java.lang.ProcessBuilder' }, resolver),
        false
      )
    })
  })

  describe('real CLI with taint_flow_java_input and --ruleConfigFile', function () {
    this.timeout(120000)
    for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
      for (const constructorSignature of ['simple', '_CTOR_']) {
        it(`${analyzer} preserves constructor sinks (${constructorSignature}) and prunes safe constructors`, () => {
          fs.mkdirSync(artifacts, { recursive: true })
          const root = fs.mkdtempSync(path.join(artifacts, `${analyzer}-${constructorSignature}-`))
          const sourcePath = path.join(root, 'source')
          fs.mkdirSync(path.join(sourcePath, 'demo'), { recursive: true })
          const source = `package demo;
import java.io.FileInputStream;
import java.net.*;
import java.util.ArrayList;
public class ConstructorEntries {
  public void processBuilder(String input) { new ProcessBuilder(input); }
  public void fileInputStream(String input) throws Exception { new FileInputStream(input); }
  public void url(String input) throws Exception { new URL(input); }
  public void helper(String input) {
    if (input != null) {
      try { new SafeHelper(input); } catch (Exception ignored) {}
    }
  }
  public void stringBuilder(String input) { new StringBuilder(input); }
  public void arrayList(String input) { new ArrayList<String>(); }
}
`
          fs.writeFileSync(path.join(sourcePath, 'demo/ConstructorEntries.java'), source)
          fs.writeFileSync(
            path.join(sourcePath, 'demo/SafeHelper.java'),
            `package demo;
public class SafeHelper {
  public SafeHelper(String input) { FixtureSink.accept(input); }
}
`
          )
          fs.writeFileSync(
            path.join(sourcePath, 'demo/FixtureSink.java'),
            `package demo;
public class FixtureSink { public static void accept(String value) {} }
`
          )
          const entrypoints = ['processBuilder', 'fileInputStream', 'url', 'helper', 'stringBuilder', 'arrayList'].map(
            (functionName) => ({
              packageName: 'demo.ConstructorEntries',
              functionName,
              filePath: '',
            })
          )
          const sinks = [
            ['java.lang.ProcessBuilder', 'ProcessBuilder'],
            ['java.io.FileInputStream', 'FileInputStream'],
            ['java.net.URL', 'URL'],
          ].map(([calleeType, simpleName]) => ({
            calleeType,
            fsig: constructorSignature === '_CTOR_' ? '_CTOR_' : simpleName,
            args: ['0'],
            attribute: 'ConstructorSink',
          }))
          sinks.push({ calleeType: 'demo.FixtureSink', fsig: 'accept', args: ['0'], attribute: 'HelperSink' })
          const rulePath = path.join(root, 'rules.json')
          fs.writeFileSync(
            rulePath,
            JSON.stringify([
              {
                checkerIds: ['taint_flow_java_input'],
                sources: { TaintSource: [{ path: 'input', kind: 'JAVA_INPUT', scopeFile: 'all', scopeFunc: 'all' }] },
                sinks: { FuncCallTaintSink: sinks },
                entrypoints,
              },
            ])
          )
          const reportPath = path.join(root, 'report')
          const cli = spawnSync(
            process.execPath,
            [
              '--require',
              'tsx/cjs',
              path.join(repoRoot, 'src/main.ts'),
              '--sourcePath',
              sourcePath.replace(/\\/g, '/'),
              '--language',
              'java',
              '--analyzer',
              analyzer,
              '--checkerIds',
              'taint_flow_java_input',
              '--ruleConfigFile',
              rulePath,
              '--entrypointMode',
              'ONLY_CUSTOM',
              '--report',
              reportPath,
              '--workerCount',
              '1',
            ],
            { cwd: repoRoot, encoding: 'utf8', timeout: 90000, maxBuffer: 16 * 1024 * 1024 }
          )
          const output = `${cli.stdout ?? ''}\n${cli.stderr ?? ''}`
          fs.writeFileSync(path.join(root, 'cli.log'), output)
          assert.ifError(cli.error)
          assert.strictEqual(cli.status, 0, output)
          assert.ok(output.includes('EntryPoint pruning is enabled'), output)
          for (const method of ['stringBuilder', 'arrayList']) {
            assert.ok(output.includes(`.${method}] is pruned`), `safe entrypoint ${method} was not pruned\n${output}`)
          }
          for (const method of ['processBuilder', 'fileInputStream', 'url', 'helper']) {
            assert.ok(!output.includes(`.${method}] is pruned`), `sink entrypoint ${method} was pruned\n${output}`)
          }
          const sarif = JSON.parse(fs.readFileSync(path.join(reportPath, 'report.sarif'), 'utf8'))
          const findings = sarif.runs.flatMap((run: { results?: unknown[] }) => run.results ?? [])
          assert.strictEqual(
            findings.length,
            4,
            `expected exactly three external constructor sinks and one helper sink\n${output}`
          )
          for (const expression of ['new ProcessBuilder(input)', 'new FileInputStream(input)', 'new URL(input)']) {
            const line = source.split('\n').findIndex((text) => text.includes(expression)) + 1
            assert.ok(
              findings.some((finding: any) =>
                finding.locations?.some(
                  (location: any) =>
                    location.physicalLocation?.region?.startLine === line &&
                    location.physicalLocation?.artifactLocation?.uri?.endsWith('ConstructorEntries.java')
                )
              ),
              `missing finding for ${expression}\n${JSON.stringify(findings)}`
            )
          }
          assert.ok(
            findings.some((finding: any) =>
              finding.locations?.some((location: any) =>
                location.physicalLocation?.artifactLocation?.uri?.endsWith('SafeHelper.java')
              )
            ),
            `missing delegated constructor finding\n${JSON.stringify(findings)}`
          )
        })
      }
    }
  })
})
