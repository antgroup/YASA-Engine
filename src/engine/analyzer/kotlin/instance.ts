/** Allocation identity and mutable fields for one path.
 */
export default class Instance {
  fields = new Map<string, any>()

  /** Allocate a fresh object.
   * @param type Qualified class name
   * @param id Path-local allocation number
   * @param ancestry Compiler classifier names
   */
  constructor(
    readonly type: string,
    readonly id: number,
    readonly ancestry: string[]
  ) {}
}
