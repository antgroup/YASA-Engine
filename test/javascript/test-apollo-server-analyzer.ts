import * as assert from 'assert'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { before, describe, it } from 'mocha'

type FieldFlow = { field: string; source: string; sink: string }
type Entry = { attribute: string }

// The CLI parses these files without loading Apollo or starting a server.
const catalog = `import { ApolloServer as Server } from '@apollo/server'
const typeDefs = \`
  input BookInput { title: String! }
  type Book { title: String!, edition: Int!, label(prefix: String!): String! }
  type Query {
    greet(name: String!): String!
    book(input: BookInput!): Book!
    version(label: String): String!
    enabled(disabled: Boolean!): Boolean!
    first(names: [String!]!): String
  }
  type Mutation { rename(name: String!): String! }
\`
function greeting(name: string) { return 'Hello ' + name }
const resolvers = [
  {
    Query: {
      greet: function welcome(_, { name }) { return greeting(name) },
      book(_, { input: { title } }) { return { title, edition: 1 } },
      enabled(_, args) { return !args.disabled },
      first(_, args) { return args.names[0] },
      version(_, args) { return args.label }
    },
    Book: {
      __isTypeOf(parent) { return !!parent.title },
      label(parent, args) { return args.prefix + parent.title }
    },
    Mutation: { rename: async (_, args) => args.name }
  },
  { Query: { version: { resolve() { return 'replacement' } } } }
]
const unused = { Query: { unused: (_, args) => args.name } }
new Server({ typeDefs, resolvers })
`

const labels = `const { ApolloServer } = require('@apollo/server')
function label(parent, args, context) {
  return { value: args.text, locale: context.locale, category: parent?.category }
}
new ApolloServer({
  typeDefs: \`
    type Label { value: String!, locale: String, category: String }
    type Query { primary(text: String!): Label, secondary(text: String!): Label }
  \`,
  resolvers: { Query: { primary: label, secondary: label } }
})
`

const unrelated = `class ApolloServer {}
new ApolloServer({ resolvers: { Query: { local: (_, args) => args.name } } })
`

describe('Apollo Server resolver analysis', function () {
  this.timeout(75000)
  let root: string
  let source: string

  before(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-apollo-'))
    source = path.join(root, 'src')
    fs.mkdirSync(source)
    fs.writeFileSync(path.join(source, 'catalog.ts'), catalog)
    fs.writeFileSync(path.join(source, 'labels.js'), labels)
    fs.writeFileSync(path.join(source, 'unrelated.js'), unrelated)
  })

  // Each process starts with a fresh CLI configuration.
  function analyze(filename: string, ...options: string[]) {
    const report = fs.mkdtempSync(path.join(root, 'report-'))
    execFileSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        'src/main.ts',
        '--language',
        'javascript',
        '--analyzer',
        'ApolloServerAnalyzer',
        '--checkerIds',
        'apollo_fields',
        '--sourcePath',
        source,
        '--report',
        report,
        '--workerCount',
        '0',
        ...options,
      ],
      { cwd: path.resolve(__dirname, '../..'), timeout: 60000 }
    )
    return JSON.parse(fs.readFileSync(path.join(report, filename), 'utf8'))
  }

  it('maps only field arguments to returned paths, including nested destructuring and helper returns', () => {
    const flows: FieldFlow[] = analyze('apollo-fields.json')
    const rows = flows.map(({ field, source, sink }) => [field, source, sink])
    assert.deepStrictEqual(rows.sort(), [
      ['Book.label', 'args.prefix', 'return'],
      ['Mutation.rename', 'args.name', 'return'],
      ['Query.book', 'args.input.title', 'return.title'],
      ['Query.enabled', 'args.disabled', 'return'],
      ['Query.first', 'args.names[0]', 'return'],
      ['Query.greet', 'args.name', 'return'],
      ['Query.primary', 'args.text', 'return.value'],
      ['Query.secondary', 'args.text', 'return.value'],
    ])
  })

  it('keeps registered fields, applies overrides and skips unused maps and local lookalikes', () => {
    const entries: Entry[] = analyze('entrypoints.json', '--dumpEntrypoint').entryPoints
    assert.deepStrictEqual(entries.map((entry) => entry.attribute).sort(), [
      'Book.label',
      'Mutation.rename',
      'Query.book',
      'Query.enabled',
      'Query.first',
      'Query.greet',
      'Query.primary',
      'Query.secondary',
      'Query.version',
    ])
  })

  it('respects ONLY_CUSTOM when collecting resolver entry points', () => {
    const dump = analyze('entrypoints.json', '--dumpEntrypoint', '--entrypointMode', 'ONLY_CUSTOM')
    assert.deepStrictEqual(dump.entryPoints, [])
  })
})
