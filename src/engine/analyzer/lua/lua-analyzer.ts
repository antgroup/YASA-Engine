import * as path from 'path'
import type { IConfig } from '../../../config'
import type { CallExpression, FunctionDefinition, Node, TupleExpression } from '../../../types/uast'
import type { LuaCompileUnit } from '../../parser/lua/lua-ast-builder'
import { FunctionValue } from '../common/value/function'
import { Scoped } from '../common/value/scoped'
import { LuaFlow, type Procedure } from './lua-flow'

const Analyzer = require('../common/analyzer')
const CheckerManager = require('../common/checker-manager')
const BasicRuleHandler = require('../../../checker/common/rules-basic-handler')
const Parser = require('../../parser/parser')
const AstUtil = require('../../../util/ast-util')
const EntryPoint = require('../common/entrypoint/entrypoint')
const { ENGIN_START_FILE_BEGIN, ENGIN_START_FUNCALL } = require('../../../util/constant')

function display(node: Node): string {
  if (node.type === 'Identifier') return node.name
  if (node.type === 'MemberAccess') {
    const key = node.computed ? '[' + display(node.property) + ']' : '.' + display(node.property)
    return display(node.object) + key
  }
  if (node.type === 'Literal') return JSON.stringify(node.value)
  if (node.type === 'CallExpression') return display(node.callee) + '()'
  return '<expression>'
}

class LuaAnalyzer extends Analyzer {
  private flow!: LuaFlow
  private readonly scopes = new Map<Procedure, Scoped>()

  constructor(options: IConfig) {
    const ids = [...(options.checkerIds ?? [])]
    if (!ids.length && !options.checkerPackIds?.length) ids.push('lua_duplicate_table_key')
    if ((options.dumpCG || options.dumpAllCG) && !ids.includes('callgraph')) ids.push('callgraph')
    super(new CheckerManager(options, ids, options.checkerPackIds, undefined, BasicRuleHandler), options)
  }

  async preProcess(dir: string) {
    const files = await Parser.parseProject(dir, this.options, this.sourceCodeCache)
    this.prepare(dir, files)
  }

  preProcess4SingleFile(source: string, fileName: string) {
    this.sourceCodeCache.set(fileName, source.split('\n'))
    const ast = Parser.parseSingleFile(fileName, { ...this.options, sourcefile: fileName }, this.sourceCodeCache)
    this.prepare(path.dirname(fileName), { [fileName]: ast })
  }

  private prepare(root: string, files: Record<string, LuaCompileUnit | null>) {
    let width = 1
    for (const ast of Object.values(files)) {
      AstUtil.visit(ast, {
        TupleExpression: (node: TupleExpression) => {
          width = Math.max(width, node.elements.length)
        },
        FunctionDefinition: (node: FunctionDefinition) => {
          width = Math.max(width, node.parameters.length)
        },
        CallExpression: (node: CallExpression) => {
          width = Math.max(width, node.arguments.length)
        },
      })
    }
    this.flow = new LuaFlow(width)
    for (const [file, ast] of Object.entries(files)) {
      if (!ast) continue
      const id = path.relative(root, file).split(path.sep).join('/')
      const proc = this.flow.addModule(id, ast)
      const scope = new Scoped({ qid: id, sid: id, name: id, parent: this.topScope, ast })
      this.scopes.set(proc, scope)
      this.fileManager[file] = { uuid: this.symbolTable.register(scope), astNode: ast }
      this.topScope.context.modules.members.set(file, scope)
      const entry = new EntryPoint(ENGIN_START_FILE_BEGIN)
      entry.filePath = file
      entry.attribute = 'lua-chunk'
      entry.scopeVal = scope
      entry.entryPointSymVal = scope
      this.entryPoints.push(entry)
    }
    // Pre-index all chunks before following require, regardless of file enumeration order.
    this.flow.solve()
    for (const proc of this.flow.functions) {
      const node = proc.node
      if (node.type !== 'FunctionDefinition') continue
      const name = node.name || (node.id ? display(node.id) : '<anonymous>')
      const qid =
        path
          .relative(root, node.loc.sourcefile || '')
          .split(path.sep)
          .join('/') +
        ':' +
        name
      const fn = new FunctionValue({ qid, sid: name, name, parent: this.topScope, ast: node })
      fn.ast.fdef = node
      this.symbolTable.register(fn)
      this.scopes.set(proc, fn)
    }
    for (const mod of this.flow.modules.values()) {
      for (const [name, proc] of this.flow.exportsOf(mod)) {
        const entry = new EntryPoint(ENGIN_START_FUNCALL)
        entry.filePath = proc.node.loc.sourcefile
        entry.functionName = name
        entry.attribute = 'lua-export'
        entry.scopeVal = this.scopes.get(mod)
        entry.entryPointSymVal = this.scopes.get(proc)
        this.entryPoints.push(entry)
      }
    }
  }

  symbolInterpret() {
    // Use the common checker hooks so Lua emits the same graph and source
    // locations as the other front ends, including calls in uninvoked closures.
    for (const mod of this.flow.modules.values()) {
      this.checkerManager.checkAtCompileUnit(this, this.scopes.get(mod), mod.node, null, { ainfo: this.ainfo })
    }
    for (const proc of this.flow.functions) {
      const fclos = this.scopes.get(proc)!
      this.funcSymbolTable[fclos.uuid] = fclos
      this.checkerManager.checkAtFunctionDefinition(this, fclos, proc.node, null, { fclos })
    }
    for (const { caller, site, targets } of this.flow.calls) {
      const scope = this.scopes.get(caller)
      const state = { callstack: [scope] }
      const callees = targets.size
        ? Array.from(targets, (proc) => this.scopes.get(proc))
        : [{ qid: display(site.callee), vtype: 'symbol' }]
      for (const fclos of callees) {
        const info = { fclos, ainfo: this.ainfo }
        this.checkerManager.checkAtFunctionCallBefore(this, scope, site, state, info)
        this.checkerManager.checkAtFunctionCallAfter(this, scope, site, state, info)
      }
    }
    for (const mod of this.flow.modules.values()) {
      this.checkerManager.checkAtEndOfCompileUnit(this, this.scopes.get(mod), mod.node, null, { ainfo: this.ainfo })
    }
    return true
  }
}

module.exports = LuaAnalyzer
