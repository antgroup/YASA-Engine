# Ruby project analysis

Use Node.js 22.13+ or 24 and install the repository dependencies. The Ruby parser
loads the WebAssembly build of Prism via Node's WASI API. Node may print an
experimental WASI warning. No Ruby runtime or bundle install is required.
The analyzer reads UTF-8 source and does not execute the target project.

## Example

Create `sample/jobs.rb`:

```ruby
class Base
  def render
    "ok"
  end
end
class Job < Base
  def initialize(value)
    @value = value
  end
  def run
    yield @value
  end
end
```

Create `sample/main.rb`:

```ruby
require_relative 'jobs'
job = Job.new(Base.new)
job.run { |item| item.render }
config = { mode: 1, :mode => 2, "mode" => 3 }
```

From the repository root:

```sh
node --require tsx/cjs src/main.ts --sourcePath sample/main.rb --dumpAST --report main.json
node --require tsx/cjs src/main.ts --sourcePath sample --language ruby --dumpEntrypoint --report entries
node --require tsx/cjs src/main.ts --sourcePath sample --language ruby --dumpAllCG --checkerIds ruby_duplicate_hash_key --workerCount 1 --report graph
```

* `main.json` holds the UAST. Locations use one-based lines and UTF-16 columns.
* `entries/entrypoints.json` lists two files and three named methods. Method names
  use `Owner#method` for instance methods and `Owner.method` for singleton methods.
* `graph/callgraph.json` connects `Job.new` to `initialize`, `job.run` to `Job#run`,
  `yield` to the block, and `item.render` to `Base#render`. An unresolved call
  can still appear with a symbolic target.
* `graph/quality.json` reports the duplicate symbol key on line 4. The label
  `mode:` and the symbol `:mode` refer to the same key. The string `"mode"`
  is distinct. The checker compares literal keys within each hash and does
  not infer collisions from computed keys or hash expansion.

## Model and limits

Prism parses Ruby 3.4 syntax. The adapter lowers classes, methods, closures,
assignments, calls, literals, hashes, conditions and loops. For constructs
without a dedicated mapping, a sequence retains child instructions and the
Prism node kind. This does not model the full control flow of rescue, ensure
or pattern matching. The language tag extends the current UAST type locally.

All project files contribute definitions, independently of load order.
Literal require paths can link to project files. The analyzer tracks possible
receiver classes and block definitions to a fixed point, including implicit
returns, arguments, instance variables and simple accessors. Lookup handles
lexical namespaces, static mixins and superclass methods. Inherited class methods track
the actual receiver separately from the declaring class. For example,
`Child.build` calling `new` in an inherited factory produces a Child instance,
while the graph still points to the original factory definition. Direct class and
module body declarations using `alias` or literal `alias_method` can refer to
already indexed methods and local accessors. Dynamic names and aliases that
depend on a later file's load order may remain unresolved. Definitions in
reopened classes, field values on different instances and arguments from
different calls can be combined. A yield site may link to several blocks.
Dynamic loading, runtime metaprogramming, refinements, precise splat binding,
visibility and native methods are outside this model. No Ruby taint model
is enabled by this change.

Run `npm run test-ruby` for parser, analyzer, checker and CLI tests.
