import type { Command } from 'commander'

/**
 * Check for JSON help before the CLI writes its banner or reads scan settings.
 * @param program Command with its option definitions registered.
 * @param args User arguments, excluding the executable and script.
 * @returns {boolean} Whether JSON help was requested before the end of options.
 */
export function wantsJsonHelp(program: Command, args: readonly string[]): boolean {
  // Commander consumes the next token for a required value even when it starts with "--".
  let expectingValue = false
  for (const token of args) {
    if (expectingValue) {
      expectingValue = false
    } else if (token === '--') {
      return false
    } else if (token === '--help-json') {
      return true
    } else {
      expectingValue = program.options.some(
        (option) => option.required && (option.long === token || option.short === token)
      )
    }
  }
  return false
}

/**
 * Describe only the options Commander exposes in its help, including built-in help.
 * @param program The fully configured YASA command.
 * @returns {string} A JSON document suitable for stdout.
 */
export function formatJsonHelp(program: Command): string {
  const help = program.createHelp()
  const options = help.visibleOptions(program).map((option) => {
    let value = 'none'
    if (option.required) value = 'required'
    else if (option.optional) value = 'optional'
    return {
      long: option.long ?? null,
      short: option.short ?? null,
      flags: help.optionTerm(option),
      value,
      group: option.helpGroupHeading ?? null,
      description: help.optionDescription(option),
    }
  })
  return JSON.stringify({ schemaVersion: 1, name: program.name(), version: program.version(), options })
}
