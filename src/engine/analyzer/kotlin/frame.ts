import { unknown } from './values'
/** Lexical bindings with a distinct dispatch receiver.
 */
export default class Frame {
  /** Qualified name used by common call collectors.
   * @returns {string} Caller signature
   */
  get qid() {
    return this.caller
  }

  vars = new Map<string, any>()

  /** Enter a scope.
   * @param caller Enclosing callable
   * @param self Receiver
   * @param parent Lexical parent
   */
  constructor(
    readonly caller: string,
    readonly self: any,
    readonly parent?: Frame
  ) {}

  /** Find the nearest scope declaring a name.
   * @param key Binding name
   * @returns {any} Result of the analysis step
   */
  owner(key: string): Frame {
    return this.vars.has(key) || !this.parent ? this : this.parent.owner(key)
  }

  /** Read a binding without turning null into unknown.
   * @param key Binding name
   * @returns {any} Result of the analysis step
   */
  get(key: string) {
    const { vars } = this.owner(key)
    return vars.has(key) ? vars.get(key) : unknown
  }
}
