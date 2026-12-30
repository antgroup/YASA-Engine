import type { Command } from 'commander'

/**
 * Check for JSON help before the CLI writes its banner or reads scan settings.
 * @param args User arguments, excluding the executable and script.
 * @returns {boolean} Whether JSON help was requested before the end of options.
 */
export function wantsJsonHelp(args: readonly string[]): boolean {
  const index = args.indexOf('--help-json')
  return index >= 0 && !args.slice(0, index).includes('--')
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
