// Lightweight provenance tracking for the receiver of Flask route decorators.
// Preserve existing route collection for unresolved receivers, including apps
// imported from outside the scanned project. Reject only known unrelated values.
enum Binding {
  Module = 'flask-module',
  Constructor = 'flask-constructor',
  Instance = 'flask-instance',
  Other = 'other',
  FastApiModule = 'fastapi-module',
  Unknown = 'unknown',
}
export type FlaskBindings = Map<string, Binding>

const FLASK_MODULES = new Set([
  'flask',
  'flask.app',
  'flask.blueprints',
  'flask.globals',
  'flask_restx',
  'flask_restful',
])
const FLASK_CONSTRUCTORS = new Set(['Flask', 'Blueprint', 'Api', 'Namespace'])
const FASTAPI_CONSTRUCTORS = new Set(['FastAPI', 'APIRouter'])

/**
 * Read a name represented by a Python UAST node.
 * @param node UAST node
 * @returns {*} The name, if present.
 */
function nameOf(node: any): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'Literal' && typeof node.value === 'string') return node.value
  return undefined
}

/**
 * Read the source module of an import.
 * @param node Import expression
 * @returns {*} Module name, if present.
 */
function importModule(node: any): string | undefined {
  if (node?.type !== 'ImportExpression') return undefined
  return nameOf(node.from) || nameOf(node.imported)
}

/**
 * Identify supported Flask module namespaces.
 * @param name Module name
 * @returns {boolean} Whether the name denotes Flask.
 */
function isFlaskModule(name: string): boolean {
  return (
    FLASK_MODULES.has(name) ||
    name.startsWith('flask.') ||
    name.startsWith('flask_restx.') ||
    name.startsWith('flask_restful.')
  )
}

/**
 * Classify a known Flask module member.
 * @param name Member name
 * @returns {*} Binding category.
 */
function flaskMember(name: string | undefined): Binding {
  if (name && FLASK_CONSTRUCTORS.has(name)) return Binding.Constructor
  if (name === 'current_app') return Binding.Instance
  if (name === 'app' || name === 'blueprints' || name === 'globals') return Binding.Module
  return Binding.Unknown
}

/**
 * Classify an imported value.
 * @param node Import expression
 * @returns {*} Binding category.
 */
function resolveImport(node: any): Binding {
  const moduleName = importModule(node)
  if (!moduleName) return Binding.Unknown
  if (isFlaskModule(moduleName)) {
    return node.from ? flaskMember(nameOf(node.imported)) : Binding.Module
  }
  if (moduleName === 'fastapi' || moduleName.startsWith('fastapi.')) {
    if (!node.from) return Binding.FastApiModule
    return FASTAPI_CONSTRUCTORS.has(nameOf(node.imported) || '') ? Binding.Other : Binding.Unknown
  }
  // A local import may refer to an app defined in a different module.
  return Binding.Unknown
}

/**
 * Resolve known module members without assuming arbitrary objects cannot hold a Flask app.
 * @param object Binding of the object expression
 * @param property Member name
 * @returns {*} Binding of the member.
 */
function resolveMember(object: Binding | undefined, property: string | undefined): Binding {
  if (object === Binding.Module) return flaskMember(property)
  if (object === Binding.FastApiModule && FASTAPI_CONSTRUCTORS.has(property || '')) return Binding.Other
  return Binding.Unknown
}

/**
 * Trace the receiver value through local bindings.
 * @param node Expression to resolve
 * @param bindings Current lexical bindings
 * @returns {*} Binding category, or undefined for unbound names.
 */
function resolveValue(node: any, bindings: FlaskBindings): Binding | undefined {
  if (!node) return undefined
  if (node.type === 'Identifier') return bindings.get(node.name)
  if (node.type === 'ImportExpression') return resolveImport(node)
  if (node.type === 'Literal' || node.type === 'ArrayExpression' || node.type === 'ObjectExpression')
    return Binding.Other
  if (node.type === 'MemberAccess' && !node.computed) {
    return resolveMember(resolveValue(node.object, bindings), nameOf(node.property))
  }
  if (node.type === 'CallExpression') {
    const callee = resolveValue(node.callee, bindings)
    if (callee === Binding.Constructor) return Binding.Instance
    if (callee === Binding.Other) return Binding.Other
    return Binding.Unknown
  }
  return Binding.Unknown
}

/**
 * Check whether a receiver can represent a Flask route owner.
 * @param receiver Decorator receiver
 * @param bindings Current lexical bindings
 * @returns {boolean} Whether to collect the route.
 */
export function isFlaskReceiver(receiver: any, bindings: FlaskBindings): boolean {
  const binding = resolveValue(receiver, bindings)
  return binding !== Binding.Other && binding !== Binding.FastApiModule
}

/**
 * Classify a class constructor from its bases.
 * @param parents Base class bindings
 * @returns {*} Constructor binding category.
 */
function resolveClassBinding(parents: (Binding | undefined)[]): Binding {
  if (parents.includes(Binding.Constructor)) return Binding.Constructor
  if (parents.every((parent) => parent === Binding.Other)) return Binding.Other
  return Binding.Unknown
}

/**
 * Track named class and function definitions.
 * @param node Definition node
 * @param bindings Current lexical bindings
 */
function trackDefinition(node: any, bindings: FlaskBindings): void {
  if (node.type === 'ClassDefinition') {
    const parents = (node.supers || []).map((parent: any) => resolveValue(parent, bindings))
    bindings.set(node.id.name, resolveClassBinding(parents))
  } else if (node.type === 'FunctionDefinition') {
    bindings.set(node.id.name, Binding.Unknown)
  }
}

/**
 * Update lexical bindings for an assignment or declaration.
 * @param node Current UAST node
 * @param bindings Current lexical bindings
 */
export function trackBinding(node: any, bindings: FlaskBindings): void {
  if (!node) return
  if (node.type === 'AssignmentExpression' && node.operator === '=' && node.left?.type === 'Identifier') {
    bindings.set(node.left.name, resolveValue(node.right, bindings) || Binding.Unknown)
  } else if (node.type === 'VariableDeclaration' && node.id?.type === 'Identifier') {
    bindings.set(node.id.name, resolveValue(node.init, bindings) || Binding.Unknown)
  } else if (node.id?.name) {
    trackDefinition(node, bindings)
  }
}

/**
 * Forget negative provenance across unresolved control flow or deferred function execution.
 * @param bindings Current lexical bindings
 */
export function invalidateNegativeBindings(bindings: FlaskBindings): void {
  for (const [name, binding] of bindings) {
    if (binding === Binding.Other || binding === Binding.FastApiModule) bindings.set(name, Binding.Unknown)
  }
}

/**
 * Create a nested lexical scope and shadow parameters.
 * @param bindings Parent scope bindings
 * @param parameters Function parameters
 * @param deferred Whether the nested scope executes later
 * @returns {*} Nested lexical bindings.
 */
export function childBindings(bindings: FlaskBindings, parameters: any[] = [], deferred = false): FlaskBindings {
  const nested = new Map(bindings)
  if (deferred) invalidateNegativeBindings(nested)
  for (const parameter of parameters) {
    if (parameter.id?.type !== 'Identifier') continue
    const annotation = resolveValue(parameter.varType, bindings)
    nested.set(parameter.id.name, annotation === Binding.Constructor ? Binding.Instance : Binding.Unknown)
  }
  return nested
}
