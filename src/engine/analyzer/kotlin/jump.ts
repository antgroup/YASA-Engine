import { unit } from './values'
/** Non-local completion propagated through finally blocks.
 */
export default class Jump extends Error {
  /** Capture the completion kind and value.
   * @param kind Operation kind
   * @param value Input value
   */
  constructor(
    readonly kind: string,
    readonly value: any = unit
  ) {
    super(kind)
  }
}
