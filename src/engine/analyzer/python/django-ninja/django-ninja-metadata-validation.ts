import type { DjangoNinjaMetadataReport } from './django-ninja-metadata-report'

export type MetadataValidationIssue = {
  declarationIndex: number
  code: 'receiver-registration-mismatch' | 'signature-name-mismatch' | 'default-form-mismatch'
  parameterIndex?: number
}

export type MetadataDocumentValidation =
  | { valid: true; issues: [] }
  | { valid: false; issues: Array<MetadataValidationIssue | { code: 'invalid-report-shape' }> }

const registrations = new Set(['api-declared', 'router-attached', 'router-unattached'])
const kinds = new Set([
  'positional_only',
  'positional_or_keyword',
  'keyword_only',
  'var_positional',
  'var_keyword',
  'unknown',
])
const annotations = new Set(['unannotated', 'primitive', 'structured'])
const defaults = new Set(['literal', 'call', 'expression'])
const methods = new Set(['get', 'post', 'put', 'patch', 'delete', 'api_operation'])
const httpMethods = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT'])

/** @param value Candidate JSON object. @returns {boolean} Whether it is a record. */
function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** @param value Candidate parameter metadata. @returns {boolean} Whether required fields are valid. */
function parameterShape(value: unknown): boolean {
  if (!record(value)) return false
  return (
    typeof value.name === 'string' &&
    typeof value.kind === 'string' &&
    kinds.has(value.kind) &&
    typeof value.annotation === 'string' &&
    annotations.has(value.annotation) &&
    typeof value.hasDefault === 'boolean' &&
    (value.schemaDeclaration === undefined ||
      (value.schemaDeclaration === true && value.annotation === 'structured')) &&
    (value.primitiveType === undefined || typeof value.primitiveType === 'string') &&
    (value.defaultForm === undefined || (typeof value.defaultForm === 'string' && defaults.has(value.defaultForm)))
  )
}

/** @param value Candidate declaration. @returns {boolean} Whether optional literal method metadata is consistent. */
function methodShape(value: Record<string, unknown>): boolean {
  if (typeof value.method !== 'string' || !methods.has(value.method)) return false
  const declared = value.declaredHttpMethods
  if (declared === undefined) return true
  if (value.method !== 'api_operation' || !Array.isArray(declared) || declared.length === 0) return false
  return (
    declared.every((verb) => typeof verb === 'string' && httpMethods.has(verb)) &&
    new Set(declared).size === declared.length
  )
}
/** @param value Candidate declaration metadata. @returns {boolean} Whether required fields are valid. */
function declarationShape(value: unknown): boolean {
  if (!record(value)) return false
  return (
    typeof value.module === 'string' &&
    typeof value.handler === 'string' &&
    methodShape(value) &&
    typeof value.isAsync === 'boolean' &&
    (value.receiver === 'NinjaAPI' || value.receiver === 'Router') &&
    typeof value.registration === 'string' &&
    registrations.has(value.registration) &&
    Array.isArray(value.parameterNames) &&
    value.parameterNames.every((name) => typeof name === 'string') &&
    Array.isArray(value.signature) &&
    value.signature.every(parameterShape)
  )
}

/**
 * Check a deserialized version-1 diagnostic independently of the Python analyzer.
 * @param value Parsed JSON value, not necessarily trusted or valid.
 * @returns {MetadataDocumentValidation} Shape and semantic consistency results.
 */
export function validateDjangoNinjaMetadataDocument(value: unknown): MetadataDocumentValidation {
  if (
    !record(value) ||
    value.schemaVersion !== 1 ||
    value.kind !== 'django-ninja-route-declarations' ||
    !Array.isArray(value.declarations) ||
    !value.declarations.every(declarationShape)
  )
    return { valid: false, issues: [{ code: 'invalid-report-shape' }] }
  const issues = validateDjangoNinjaMetadataReport(value as unknown as DjangoNinjaMetadataReport)
  return issues.length ? { valid: false, issues } : { valid: true, issues: [] }
}

/**
 * Validate cross-field invariants in a typed diagnostic report without inspecting
 * Python source, external inputs, or default expression contents.
 * @param report Previously constructed metadata report.
 * @returns {MetadataValidationIssue[]} Structured consistency issues, if any.
 */
export function validateDjangoNinjaMetadataReport(report: DjangoNinjaMetadataReport): MetadataValidationIssue[] {
  const issues: MetadataValidationIssue[] = []
  report.declarations.forEach((declaration, declarationIndex) => {
    const apiRegistration = declaration.registration === 'api-declared'
    if ((declaration.receiver === 'NinjaAPI') !== apiRegistration) {
      issues.push({ declarationIndex, code: 'receiver-registration-mismatch' })
    }
    if (
      declaration.parameterNames.length !== declaration.signature.length ||
      declaration.signature.some((parameter, index) => parameter.name !== declaration.parameterNames[index])
    ) {
      issues.push({ declarationIndex, code: 'signature-name-mismatch' })
    }
    declaration.signature.forEach((parameter, parameterIndex) => {
      // The additive defaultForm field can be absent in earlier version-1 reports.
      if (!parameter.hasDefault && parameter.defaultForm !== undefined) {
        issues.push({ declarationIndex, parameterIndex, code: 'default-form-mismatch' })
      }
    })
  })
  return issues
}
