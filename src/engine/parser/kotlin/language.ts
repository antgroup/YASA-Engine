import { LANGUAGE_KEYS, type CompileUnit } from '@ant-yasa/uast-spec'

const registered = (name: string): name is CompileUnit['language'] => LANGUAGE_KEYS.includes(name)

/** Check the installed UAST registry lazily so older installations can still
 * build and use the other language frontends.
 * @returns {string} Registered language for the compile-unit builder
 */
export default function kotlinLanguage(): CompileUnit['language'] {
  const language: string = 'kotlin'
  if (!registered(language)) {
    throw new Error('Kotlin requires @ant-yasa/uast-spec with Kotlin support. See tools/kotlin/README.md.')
  }
  return language
}
