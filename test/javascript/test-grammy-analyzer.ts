import { describe, it } from 'mocha'
import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

type Message = { route: string; sources: string[]; sink: string; line: number }
type Entry = {
  attribute: string
  functionName: string
  location: { sourcefile: string; start: { line: number } }
}

// Source fixtures are parsed offline. No Telegram connection or installed grammY package is needed.
const commands = `import { Bot as ChatBot } from 'grammy'
const bot = new ChatBot('example')
function echo(ctx) {
  ctx.reply(ctx.match)
}
bot.command('echo', echo)
const alias = 'repeat'; bot.command(alias, echo)
bot.on('message:text', ctx => {
  ctx.reply(ctx.msg.text)
})
bot.command('about', ctx => ctx.reply('About this bot'))
const local = { command() {} }
local.command('local', ctx => ctx.reply(ctx.match))
`

const greetings = `const { Bot } = require('grammy')
const bot = new Bot('example')
bot.hears('hi', ctx => {
  ctx.api.sendMessage(42, ctx.message.text)
  ctx.api.sendMessage(ctx.message.text, 'constant')
})
`

const composed = `import { Bot, Composer } from 'grammy'
const bot = new Bot('offline')
const mounted = new Composer()
const unused = new Composer()
function greeting(name: string) { return 'Hello ' + name }
bot.use(mounted)
mounted.command(['hi', 'hey'], async ctx => {
  const name = ctx.match
  await ctx.reply(greeting(name))
})
unused.command('unmounted', ctx => ctx.reply(ctx.match))
bot.on('message:text').hears(/^hello (.+)$/i, ctx => ctx.reply(ctx.match[1]))
bot.callbackQuery('choice', ctx => ctx.editMessageText(ctx.callbackQuery.data))
bot.command('constant', ctx => ctx.reply('fixed', { parse_mode: ctx.match }))
bot.callbackQuery('no-message', ctx => ctx.reply(ctx.message.text))
bot.command([], ctx => ctx.reply(ctx.msg.text))
bot.use(mounted)
`

// Run each mode in a fresh process so the CLI's global Config cannot leak across tests.
function analyze(files: Record<string, string>, ...options: string[]) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-grammy-'))
  const source = path.join(root, 'src')
  const report = path.join(root, 'report')
  fs.mkdirSync(source)
  fs.mkdirSync(report)
  for (const [file, contents] of Object.entries(files)) {
    fs.writeFileSync(path.join(source, file), contents)
  }
  execFileSync(
    process.execPath,
    [
      '--require',
      'tsx/cjs',
      'src/main.ts',
      '--sourcePath',
      source,
      '--language',
      'javascript',
      '--analyzer',
      'GrammyAnalyzer',
      '--checkerIds',
      'grammy_messages',
      '--report',
      report,
      '--workerCount',
      '0',
      ...options,
    ],
    { cwd: path.resolve(__dirname, '../..'), timeout: 60000 }
  )
  const filename = options.includes('--dumpEntrypoint') ? 'entrypoints.json' : 'grammy-messages.json'
  return JSON.parse(fs.readFileSync(path.join(report, filename), 'utf8'))
}

describe('grammY message navigation', function () {
  this.timeout(75000)
  const examples = { 'commands.js': commands, 'greetings.js': greetings }

  it('keeps both registrations of a shared handler and tracks only the message argument', () => {
    const messages: Message[] = analyze(examples)
    const rows = messages.map(({ route, sources, sink, line }) => ({ route, sources, sink, line }))
    assert.deepStrictEqual(
      rows.sort((a, b) => a.route.localeCompare(b.route)),
      [
        { route: 'command:echo', sources: ['ctx.match'], sink: 'ctx.reply', line: 4 },
        { route: 'command:repeat', sources: ['ctx.match'], sink: 'ctx.reply', line: 4 },
        { route: 'hears:hi', sources: ['ctx.message.text'], sink: 'ctx.api.sendMessage', line: 4 },
        { route: 'on:message:text', sources: ['ctx.msg.text'], sink: 'ctx.reply', line: 9 },
      ]
    )
  })

  it('dumps handler locations even for constant replies and ignores unrelated command methods', () => {
    const entries: Entry[] = analyze(examples, '--dumpEntrypoint').entryPoints
    const routes = entries.map((entry) => entry.attribute).sort()
    assert.deepStrictEqual(routes, ['command:about', 'command:echo', 'command:repeat', 'hears:hi', 'on:message:text'])
    for (const entry of entries) {
      assert.ok(entry.functionName, entry.attribute)
      if (entry.attribute === 'command:echo' || entry.attribute === 'command:repeat') {
        assert.strictEqual(entry.functionName, 'echo')
        assert.strictEqual(path.basename(entry.location.sourcefile), 'commands.js')
        assert.strictEqual(entry.location.start.line, 3)
      }
    }
  })

  it('follows mounted TypeScript composers, filters, capture groups and helper returns', () => {
    const messages: Message[] = analyze({ 'bot.ts': composed })
    const rows = messages.map(({ route, sources, sink }) => [route, sources.join(','), sink])
    assert.deepStrictEqual(rows.sort(), [
      ['callbackQuery:choice', 'ctx.callbackQuery.data', 'ctx.editMessageText'],
      ['command:hey', 'ctx.match', 'ctx.reply'],
      ['command:hi', 'ctx.match', 'ctx.reply'],
      ['on:message:text > hears:/^hello (.+)$/i', 'ctx.match', 'ctx.reply'],
    ])
  })

  it('skips automatic route discovery in ONLY_CUSTOM mode', () => {
    const result = analyze(examples, '--dumpEntrypoint', '--entrypointMode', 'ONLY_CUSTOM')
    assert.deepStrictEqual(result.entryPoints, [])
  })
})
