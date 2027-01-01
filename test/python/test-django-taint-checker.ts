import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { beforeEach, afterEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const FileUtil = require('../../src/util/file-util')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const DjangoTaintChecker = require('../../src/checker/taint/python/django-taint-checker')
const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer')

type AstNode = Record<string, any>

function loc(sourcefile: string, startLine = 1, endLine = startLine): AstNode {
  return {
    sourcefile,
    start: { line: startLine, column: 0 },
    end: { line: endLine, column: 0 },
  }
}

function identifier(name: string, sourcefile: string, line = 1): AstNode {
  return { type: 'Identifier', name, loc: loc(sourcefile, line) }
}

function literal(value: string, sourcefile: string, line = 1): AstNode {
  return { type: 'Literal', value, literalType: 'string', loc: loc(sourcefile, line) }
}

function memberAccess(object: AstNode, propName: string, sourcefile: string, line = 1): AstNode {
  return {
    type: 'MemberAccess',
    object,
    property: identifier(propName, sourcefile, line),
    computed: false,
    loc: loc(sourcefile, line),
  }
}

function callExpr(callee: AstNode, args: AstNode[], sourcefile: string, line = 1): AstNode {
  return {
    type: 'CallExpression',
    callee,
    arguments: args,
    loc: loc(sourcefile, line),
  }
}

function importDecl(fromModule: string, importedName: string, localName: string, sourcefile: string, line = 1): AstNode {
  return {
    type: 'VariableDeclaration',
    id: identifier(localName, sourcefile, line),
    init: {
      type: 'ImportExpression',
      from: fromModule ? literal(fromModule, sourcefile, line) : null,
      imported: identifier(importedName, sourcefile, line),
      local: identifier(localName, sourcefile, line),
      loc: loc(sourcefile, line),
    },
    loc: loc(sourcefile, line),
  }
}

function listExpr(elements: AstNode[], sourcefile: string, line = 1): AstNode {
  return {
    type: 'ObjectExpression',
    properties: elements.map((el, idx) => ({
      type: 'ObjectProperty',
      key: literal(String(idx), sourcefile, line),
      value: el,
    })),
    loc: loc(sourcefile, line),
  }
}

function makeFuncFclos(
  funcName: string,
  paramNames: string[],
  sourcefile: string,
  startLine = 10,
  endLine = 25,
  decorators: AstNode[] = []
): AstNode {
  const parameters = paramNames.map((name, idx) => ({
    type: 'VariableDeclaration',
    id: identifier(name, sourcefile, startLine),
    loc: loc(sourcefile, startLine, endLine),
    _meta: name === 'kwargs' ? { varkw: true } : { idx },
  }))
  const fdef = {
    type: 'FunctionDefinition',
    id: identifier(funcName, sourcefile, startLine),
    parameters,
    loc: loc(sourcefile, startLine, endLine),
  }
  return {
    vtype: 'fclos',
    sid: funcName,
    qid: `${funcName}`,
    decorators,
    ast: { node: fdef, fdef },
    parent: { vtype: 'scope', value: {} },
  }
}

function makeMockAnalyzer(
  resolvedMap: Map<string, AstNode>,
  moduleMembers: Map<string, AstNode>,
  fileList: string[] = []
): AstNode {
  return {
    entryPoints: [] as AstNode[],
    fileList,
    topScope: {
      context: {
        modules: {
          members: moduleMembers,
        },
      },
    },
    processInstruction(_scope: any, node: AstNode) {
      if (node.type === 'MemberAccess') {
        const key = `${node.object?.name}.${node.property?.name}`
        return resolvedMap.get(key) || { vtype: 'symbol', sid: key }
      }
      if (node.type === 'Identifier') {
        return resolvedMap.get(node.name) || { vtype: 'symbol', sid: node.name }
      }
      return { vtype: 'symbol' }
    },
  }
}

describe('Cross-platform path & Python Windows compatibility (Issue #122)', () => {
  it('extractRelativePath normalizes Windows backslashes, mixed separators, and trailing slashes', () => {
    assert.strictEqual(
      FileUtil.extractRelativePath('D:\\docs\\sast\\pygoat\\introduction\\views.py', 'D:/docs/sast/pygoat/'),
      '/introduction/views.py'
    )
    assert.strictEqual(
      FileUtil.extractRelativePath('D:\\docs\\sast\\pygoat\\introduction\\views.py', 'D:\\docs\\sast\\pygoat'),
      '/introduction/views.py'
    )
    assert.strictEqual(
      FileUtil.extractRelativePath('/workspace/pygoat/introduction/views.py', '/workspace/pygoat/'),
      '/introduction/views.py'
    )
    assert.strictEqual(
      FileUtil.extractRelativePath('/workspace/pygoat/introduction/views.py', '/workspace/pygoat'),
      '/introduction/views.py'
    )
  })

  it('resolveUastBinaryPath locates uast4py binary (including .exe on Windows)', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-uast-bin-'))
    try {
      const binDir = path.join(tmpDir, 'uast4py')
      fs.mkdirSync(binDir, { recursive: true })
      const binName = process.platform === 'win32' ? 'uast4py.exe' : 'uast4py'
      const binFile = path.join(binDir, binName)
      fs.writeFileSync(binFile, '')
      const resolved = FileUtil.resolveUastBinaryPath({
        uastSDKPath: tmpDir,
        binaryName: 'uast4py',
        devPath: path.join(tmpDir, 'nonexistent'),
      })
      assert.strictEqual(resolved, binFile)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('introduceTaintAtIdentifier matches Windows sourcefile against POSIX scopeFile', () => {
    BasicRuleHandler.setPreprocessReady(true)
    const val = new PrimitiveValue('', 'request', 'request', 'string')
    const node = identifier('request', 'D:\\docs\\sast\\pygoat\\introduction\\views.py', 15)
    const sourceScope = [
      {
        path: 'request',
        kind: 'PYTHON_INPUT',
        scopeFile: '/introduction/views.py',
        scopeFunc: 'cmd',
        locStart: 10,
        locEnd: 30,
      },
    ]

    const result = IntroduceTaint.introduceTaintAtIdentifier(null, {}, node, val, sourceScope)
    assert.strictEqual(result.taint.containsTag('PYTHON_INPUT'), true)
  })

  it('PythonAnalyzer.preloadFileToPackage normalizes Windows separators without corrupting package names', () => {
    const prevMaindir = Config.maindir
    try {
      Config.maindir = 'D:\\docs\\sast\\pygoat\\'
      const analyzer = new PythonAnalyzer({
        language: 'python',
        checkerIds: [],
        checkerPackIds: [],
      })
      const createdSubPackages: string[] = []
      const fakePkgScope = { uuid: 'pkg-uuid', ast: { node: null } }
      analyzer.topScope = {
        context: {
          modules: { members: new Map() },
          packages: {
            getSubPackage(name: string) {
              createdSubPackages.push(name)
              return fakePkgScope
            },
          },
        },
      }
      analyzer.preloadFileToPackage(
        { type: 'CompileUnit', body: [] },
        'D:\\docs\\sast\\pygoat\\introduction\\views.py'
      )
      assert.strictEqual(createdSubPackages.length, 1)
      assert.strictEqual(createdSubPackages[0].includes('\\'), false)
      assert.ok(createdSubPackages[0].endsWith('introduction'))
    } finally {
      Config.maindir = prevMaindir
    }
  })
})

describe('DjangoTaintChecker PyGoat & cross-platform regression tests (Issue #122)', () => {
  let prevMaindir: string
  let prevMaindirPrefix: string
  let prevAnalyzer: string
  let prevLanguage: string

  beforeEach(() => {
    prevMaindir = Config.maindir
    prevMaindirPrefix = Config.maindirPrefix
    prevAnalyzer = Config.analyzer
    prevLanguage = Config.language
    Config.maindir = 'D:/docs/sast/pygoat/'
    Config.maindirPrefix = 'D:/docs/sast/pygoat'
    Config.analyzer = 'PythonAnalyzer'
    Config.language = 'python'
    BasicRuleHandler.setPreprocessReady(true)
  })

  afterEach(() => {
    Config.maindir = prevMaindir
    Config.maindirPrefix = prevMaindirPrefix
    Config.analyzer = prevAnalyzer
    Config.language = prevLanguage
  })

  it('registers Windows backslash urls.py and isolates registerFile across checker instances', () => {
    const urlsFile = 'D:\\docs\\sast\\pygoat\\introduction\\urls.py'
    const viewsFile = 'D:\\docs\\sast\\pygoat\\introduction\\views.py'
    const cmdFclos = makeFuncFclos('cmd', ['request'], viewsFile, 188, 195)

    const checkerA = new DjangoTaintChecker(new ResultManager())
    const checkerB = new DjangoTaintChecker(new ResultManager())

    const compileUnit = {
      type: 'CompileUnit',
      loc: loc(urlsFile, 1, 20),
      body: [
        // Null-init VariableDeclaration should not throw
        { type: 'VariableDeclaration', id: identifier('app_name', urlsFile, 1), init: null, loc: loc(urlsFile, 1) },
        importDecl('django.urls', 'include', 'include', urlsFile, 2),
        importDecl('django.urls', 'path', 'path', urlsFile, 2),
      ],
    }

    checkerA.triggerAtCompileUnit(null, null, compileUnit, null, null)

    const urlpatternsAssign = {
      type: 'AssignmentExpression',
      left: identifier('urlpatterns', urlsFile, 5),
      right: listExpr(
        [
          callExpr(
            identifier('path', urlsFile, 6),
            [literal('cmd', urlsFile, 6), memberAccess(identifier('views', urlsFile, 6), 'cmd', urlsFile, 6)],
            urlsFile,
            6
          ),
        ],
        urlsFile,
        5
      ),
      loc: loc(urlsFile, 5, 8),
    }

    const analyzerA = makeMockAnalyzer(new Map([['views.cmd', cmdFclos]]), new Map())
    const analyzerB = makeMockAnalyzer(new Map([['views.cmd', cmdFclos]]), new Map())

    checkerA.triggerAtAssignment(analyzerA, {}, urlpatternsAssign, {}, null)
    checkerB.triggerAtAssignment(analyzerB, {}, urlpatternsAssign, {}, null)

    assert.strictEqual(analyzerA.entryPoints.length, 1)
    assert.strictEqual(analyzerA.entryPoints[0].functionName, 'cmd')
    assert.strictEqual(analyzerA.entryPoints[0].filePath, '/introduction/views.py')
    assert.strictEqual(checkerA.sourceScope.value.length, 1)
    assert.strictEqual(checkerA.sourceScope.value[0].path, 'request')
    assert.strictEqual(checkerA.sourceScope.value[0].scopeFile, '/introduction/views.py')

    // checkerB did not process CompileUnit, so instance-level registerFile must not leak from checkerA
    assert.strictEqual(analyzerB.entryPoints.length, 0)
  })

  it('recognizes Django imports inside TryStatement/IfStatement and *_urls.py files', () => {
    const urlsFile = 'D:\\docs\\sast\\pygoat\\app\\api_urls.py'
    const viewsFile = 'D:\\docs\\sast\\pygoat\\app\\views.py'
    const fclos = makeFuncFclos('search', ['request'], viewsFile, 10, 20)

    const checker = new DjangoTaintChecker(new ResultManager())
    const compileUnit = {
      type: 'CompileUnit',
      loc: loc(urlsFile, 1, 20),
      body: [
        {
          type: 'TryStatement',
          body: [importDecl('django.urls', 're_path', 're_path', urlsFile, 2)],
          handlers: [
            {
              type: 'CatchClause',
              body: [importDecl('django.conf.urls', 'url', 'url', urlsFile, 4)],
            },
          ],
        },
      ],
    }

    checker.triggerAtCompileUnit(null, null, compileUnit, null, null)

    const urlpatternsAssign = {
      type: 'AssignmentExpression',
      left: identifier('urlpatterns', urlsFile, 6),
      right: listExpr(
        [
          callExpr(
            identifier('re_path', urlsFile, 7),
            [literal('^search/$', urlsFile, 7), memberAccess(identifier('views', urlsFile, 7), 'search', urlsFile, 7)],
            urlsFile,
            7
          ),
        ],
        urlsFile,
        6
      ),
      loc: loc(urlsFile, 6, 8),
    }

    const analyzer = makeMockAnalyzer(new Map([['views.search', fclos]]), new Map())
    checker.triggerAtAssignment(analyzer, {}, urlpatternsAssign, {}, null)

    assert.strictEqual(analyzer.entryPoints.length, 1)
    assert.strictEqual(analyzer.entryPoints[0].functionName, 'search')
  })

  it('taints ALL URL parameters (not only the first) and sets skipDecorators on decorated views', () => {
    const urlsFile = '/repo/app/urls.py'
    const viewsFile = '/repo/app/views.py'
    Config.maindir = '/repo/'
    Config.maindirPrefix = '/repo'

    const detailFclos = makeFuncFclos(
      'detail',
      ['request', 'org', 'item_id'],
      viewsFile,
      10,
      30,
      [identifier('csrf_exempt', viewsFile, 9)]
    )

    const checker = new DjangoTaintChecker(new ResultManager())
    checker.triggerAtCompileUnit(
      null,
      null,
      {
        type: 'CompileUnit',
        loc: loc(urlsFile, 1, 10),
        body: [importDecl('django.urls', 'path', 'path', urlsFile, 1)],
      },
      null,
      null
    )

    const urlpatternsAssign = {
      type: 'AssignmentExpression',
      left: identifier('urlpatterns', urlsFile, 3),
      right: listExpr(
        [
          callExpr(
            identifier('path', urlsFile, 4),
            [
              literal('org/<str:org>/item/<int:item_id>/', urlsFile, 4),
              memberAccess(identifier('views', urlsFile, 4), 'detail', urlsFile, 4),
            ],
            urlsFile,
            4
          ),
        ],
        urlsFile,
        3
      ),
      loc: loc(urlsFile, 3, 5),
    }

    const analyzer = makeMockAnalyzer(new Map([['views.detail', detailFclos]]), new Map())
    checker.triggerAtAssignment(analyzer, {}, urlpatternsAssign, {}, null)

    assert.strictEqual(analyzer.entryPoints.length, 1)
    assert.strictEqual(analyzer.entryPoints[0].skipDecorators, true)
    const markedParams = checker.sourceScope.value.map((s: any) => s.path).sort()
    assert.deepStrictEqual(markedParams, ['item_id', 'org', 'request'])
  })

  it('unwraps inline view decorator calls such as csrf_exempt(views.cmd) and login_required(DoItFast.as_view())', () => {
    const urlsFile = 'D:\\docs\\sast\\pygoat\\challenge\\urls.py'
    const viewsFile = 'D:\\docs\\sast\\pygoat\\challenge\\views.py'

    const cmdFclos = makeFuncFclos('cmd', ['request'], viewsFile, 10, 20)
    const cbvGet = makeFuncFclos('get', ['self', 'request', 'challenge'], viewsFile, 47, 62)
    const cbvPost = makeFuncFclos('post', ['self', 'request', 'challenge'], viewsFile, 64, 120)
    const cbvSym = {
      vtype: 'class',
      value: { get: cbvGet, post: cbvPost },
    }

    const checker = new DjangoTaintChecker(new ResultManager())
    checker.triggerAtCompileUnit(
      null,
      null,
      {
        type: 'CompileUnit',
        loc: loc(urlsFile, 1, 10),
        body: [importDecl('django.urls', 'path', 'path', urlsFile, 1)],
      },
      null,
      null
    )

    const wrappedFbv = callExpr(
      identifier('csrf_exempt', urlsFile, 4),
      [memberAccess(identifier('views', urlsFile, 4), 'cmd', urlsFile, 4)],
      urlsFile,
      4
    )
    const wrappedCbv = callExpr(
      callExpr(identifier('require_http_methods', urlsFile, 5), [listExpr([literal('GET', urlsFile, 5)], urlsFile, 5)], urlsFile, 5),
      [callExpr(memberAccess(identifier('DoItFast', urlsFile, 5), 'as_view', urlsFile, 5), [], urlsFile, 5)],
      urlsFile,
      5
    )

    const urlpatternsAssign = {
      type: 'AssignmentExpression',
      left: identifier('urlpatterns', urlsFile, 3),
      right: listExpr(
        [
          callExpr(identifier('path', urlsFile, 4), [literal('cmd/', urlsFile, 4), wrappedFbv], urlsFile, 4),
          callExpr(identifier('path', urlsFile, 5), [literal('<str:challenge>', urlsFile, 5), wrappedCbv], urlsFile, 5),
        ],
        urlsFile,
        3
      ),
      loc: loc(urlsFile, 3, 6),
    }

    const analyzer = makeMockAnalyzer(
      new Map<string, AstNode>([
        ['views.cmd', cmdFclos],
        ['DoItFast', cbvSym],
      ]),
      new Map()
    )
    checker.triggerAtAssignment(analyzer, {}, urlpatternsAssign, {}, null)

    const epNames = analyzer.entryPoints.map((e: any) => e.functionName).sort()
    assert.deepStrictEqual(epNames, ['cmd', 'get', 'post'])

    // Verify CBV self.kwargs access is tainted even when sourcefile uses POSIX vs Windows separators
    const kwargsVal = new PrimitiveValue('', 'self.kwargs', 'self.kwargs', 'string')
    checker.triggerAtMemberAccess(
      analyzer,
      null,
      memberAccess(identifier('self', 'D:/docs/sast/pygoat/challenge/views.py', 52), 'kwargs', 'D:/docs/sast/pygoat/challenge/views.py', 52),
      null,
      { res: kwargsVal }
    )
    assert.strictEqual(kwargsVal.taint.containsTag('PYTHON_INPUT'), true)
  })

  it('resolves deferred Identifier views (from .views import *) and Windows include() targets without duplicates', () => {
    const rootUrlsFile = path.normalize('D:/docs/sast/pygoat/pygoat/urls.py')
    const challengeUrlsFile = path.normalize('D:/docs/sast/pygoat/challenge/urls.py')
    const challengeViewsFile = path.normalize('D:/docs/sast/pygoat/challenge/views.py')
    const otherViewsFile = path.normalize('D:/docs/sast/pygoat/other/views.py')

    const startLabFclos = makeFuncFclos('start_lab', ['request', 'lab_image_name'], challengeViewsFile, 200, 240)
    const decoyStartLabFclos = makeFuncFclos('start_lab', ['request', 'lab_image_name'], otherViewsFile, 10, 20)

    const challengeUrlpatternsAst = listExpr(
      [
        callExpr(
          identifier('path', challengeUrlsFile, 5),
          [literal('start-lab/<slug:lab_image_name>/', challengeUrlsFile, 5), identifier('start_lab', challengeUrlsFile, 5)],
          challengeUrlsFile,
          5
        ),
      ],
      challengeUrlsFile,
      4
    )

    // Store modules with mixed POSIX/Windows keys to test cross-platform lookup
    const members = new Map<string, AstNode>()
    const analyzer = makeMockAnalyzer(new Map(), members, [
      rootUrlsFile,
      challengeUrlsFile,
      challengeViewsFile,
      otherViewsFile,
    ])

    const checker = new DjangoTaintChecker(new ResultManager())
    checker.triggerAtCompileUnit(
      analyzer,
      null,
      {
        type: 'CompileUnit',
        loc: loc(rootUrlsFile, 1, 10),
        body: [
          importDecl('django.urls', 'include', 'include', rootUrlsFile, 1),
          importDecl('django.urls', 'path', 'path', rootUrlsFile, 1),
        ],
      },
      null,
      null
    )

    // Root urls.py includes challenge.urls before challenge modules are loaded
    const rootAssign = {
      type: 'AssignmentExpression',
      left: identifier('urlpatterns', rootUrlsFile, 4),
      right: listExpr(
        [
          callExpr(
            identifier('path', rootUrlsFile, 5),
            [
              literal('challenge/', rootUrlsFile, 5),
              callExpr(identifier('include', rootUrlsFile, 5), [literal('challenge.urls', rootUrlsFile, 5)], rootUrlsFile, 5),
            ],
            rootUrlsFile,
            5
          ),
        ],
        rootUrlsFile,
        4
      ),
      loc: loc(rootUrlsFile, 4, 7),
    }
    checker.triggerAtAssignment(analyzer, {}, rootAssign, {}, null)
    assert.strictEqual(analyzer.entryPoints.length, 0)

    // Now challenge/urls.py loads with POSIX slash key while resolveImportPath returns OS-normalized path
    members.set(challengeUrlsFile.replace(/\\/g, '/'), {
      value: {
        urlpatterns: {
          ast: { node: challengeUrlpatternsAst },
        },
      },
    })
    checker.triggerAtEndOfCompileUnit(analyzer, null, null, null, null)
    // start_lab is still pending because views.py has not loaded yet
    assert.strictEqual(analyzer.entryPoints.length, 0)

    // Now both other/views.py and challenge/views.py load; sibling challenge/views.py must win
    members.set(otherViewsFile, { value: { start_lab: decoyStartLabFclos } })
    members.set(challengeViewsFile, { value: { start_lab: startLabFclos } })
    checker.triggerAtEndOfCompileUnit(analyzer, null, null, null, null)

    assert.strictEqual(analyzer.entryPoints.length, 1)
    assert.strictEqual(analyzer.entryPoints[0].functionName, 'start_lab')
    assert.strictEqual(analyzer.entryPoints[0].entryPointSymVal, startLabFclos)
    const markedParams = checker.sourceScope.value.map((s: any) => s.path).sort()
    assert.deepStrictEqual(markedParams, ['lab_image_name', 'request'])

    // Subsequent endOfCompileUnit should not duplicate already-resolved includes or views
    checker.triggerAtEndOfCompileUnit(analyzer, null, null, null, null)
    assert.strictEqual(analyzer.entryPoints.length, 1)
  })

  it('end-to-end: DjangoTaintChecker tags rule sources and reports os.system taint finding on Windows PyGoat paths', () => {
    const urlsFile = 'D:\\docs\\sast\\pygoat\\introduction\\urls.py'
    const viewsFile = 'D:\\docs\\sast\\pygoat\\introduction\\views.py'
    const cmdFclos = makeFuncFclos('cmd', ['request'], viewsFile, 188, 210)

    const checker = new DjangoTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      sources: {
        FuncCallReturnValueTaintSource: [{ fsig: 'get', values: ['0'], scopeFile: 'all', scopeFunc: 'all' }],
      },
      sinks: {
        FuncCallTaintSink: [{ fsig: 'os.system', args: ['0'], attribute: 'PythonCommandExec' }],
      },
    }

    const analyzer = makeMockAnalyzer(new Map([['views.cmd', cmdFclos]]), new Map())

    // 1. Register urls.py and collect view entrypoint + request source
    checker.triggerAtCompileUnit(
      analyzer,
      null,
      {
        type: 'CompileUnit',
        loc: loc(urlsFile, 1, 10),
        body: [importDecl('django.urls', 'path', 'path', urlsFile, 1)],
      },
      null,
      null
    )
    checker.triggerAtAssignment(
      analyzer,
      {},
      {
        type: 'AssignmentExpression',
        left: identifier('urlpatterns', urlsFile, 3),
        right: listExpr(
          [
            callExpr(
              identifier('path', urlsFile, 4),
              [literal('cmd', urlsFile, 4), memberAccess(identifier('views', urlsFile, 4), 'cmd', urlsFile, 4)],
              urlsFile,
              4
            ),
          ],
          urlsFile,
          3
        ),
        loc: loc(urlsFile, 3, 5),
      },
      {},
      null
    )

    // 2. Start analyze tags rule-configured sources with PYTHON_INPUT
    checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
    const taggedKind = checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource[0].kind
    assert.ok(
      taggedKind === 'PYTHON_INPUT' || (Array.isArray(taggedKind) && taggedKind.includes('PYTHON_INPUT'))
    )

    // 3. Simulate request identifier access inside views.py (Windows backslash sourcefile)
    const requestVal = new PrimitiveValue('', 'request', 'request', 'string')
    const requestInfo = { res: requestVal }
    checker.triggerAtIdentifier(analyzer, {}, identifier('request', viewsFile, 192), {}, requestInfo)
    assert.strictEqual(requestInfo.res.taint.containsTag('PYTHON_INPUT'), true)

    // 4. Simulate tainted value reaching os.system sink
    const sinkCallNode = callExpr(
      memberAccess(identifier('os', viewsFile, 195), 'system', viewsFile, 195),
      [identifier('request', viewsFile, 195)],
      viewsFile,
      195
    )
    const entryState = { callstack: [cmdFclos] }
    checker.triggerAtFunctionCallBefore(analyzer, {}, sinkCallNode, entryState, {
      fclos: { vtype: 'symbol', qid: 'os.system', sid: 'system' },
      callInfo: {
        callArgs: {
          args: [{ index: 0, value: requestInfo.res, kind: 'positional' }],
        },
      },
    })

    const findings = checker.resultManager.getFindings().taintflow || []
    assert.strictEqual(findings.length, 1)
    assert.ok(findings[0].ruleName.includes('os.system'))
    assert.ok(findings[0].trace.some((item: any) => item.tag === 'SOURCE: '))
  })
})
