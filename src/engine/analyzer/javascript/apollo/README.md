# Apollo Server field resolvers

`ApolloServerAnalyzer` finds [field resolvers](https://www.apollographql.com/docs/apollo-server/data/resolvers) registered through `new ApolloServer({ resolvers })` from `@apollo/server`. The `apollo_fields` checker shows which GraphQL arguments reach each resolver's return value. YASA reads the JavaScript or TypeScript source locally without installing Apollo or starting the application.

## Example

Save this as `sample/app.ts`.

```ts
import { ApolloServer } from '@apollo/server'
const typeDefs = `
  input BookInput { title: String! }
  type Book { title: String!, edition: Int! }
  type Query { book(input: BookInput!): Book!, version: String! }
`
const resolvers = {
  Query: {
    book(_, args) { return { title: args.input.title, edition: 1 } },
    version() { return '1.0' }
  }
}
new ApolloServer({ typeDefs, resolvers })
```

Run from the YASA-Engine root after installing the project dependencies.

```sh
node --require tsx/cjs src/main.ts --language typescript --analyzer ApolloServerAnalyzer --sourcePath ./sample --checkerIds apollo_fields --dumpEntrypoint --report ./routes
node --require tsx/cjs src/main.ts --language typescript --analyzer ApolloServerAnalyzer --sourcePath ./sample --checkerIds apollo_fields --report ./fields
```

The first command lists `Query.book` and `Query.version` in `routes/entrypoints.json` and stops before symbolic execution. The second writes one record to `fields/apollo-fields.json`. For `Query.book`, `args.input.title` reaches `return.title`. The constant edition and version have no argument dependencies. The record includes the resolver definition's source file and line.

## Scope

- The analyzer supports named imports, aliases and CommonJS destructuring. It reads resolver functions and `{ resolve }` descriptors from a map or an array of maps. A later definition replaces the same type and field while preserving siblings. `ONLY_CUSTOM` disables automatic discovery.
- For each registered field, the checker treats the second resolver parameter as the argument object. It follows symbolic member reads and destructuring, including values returned by helpers. Parent, context and info are separate from arguments.
- The report describes possible dependencies in resolver return values. It does not validate the schema, apply a client's selection set or simulate execution across parent and child resolvers. Prebuilt schemas and dynamically generated maps can leave fields unresolved.

Run the offline tests with `npx mocha --require tsx/cjs test/javascript/test-apollo-server-analyzer.ts`.
