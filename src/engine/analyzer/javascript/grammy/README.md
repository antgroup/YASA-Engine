# grammY message handlers

Use `--analyzer GrammyAnalyzer` to inspect JavaScript or TypeScript bots that import [grammY](https://grammy.dev/guide/). The analyzer models the module locally. It needs neither a Telegram connection nor the grammY package in the analysis environment.

## Try it

Save this example as `sample/bot.ts`.

```ts
import { Bot, Composer } from 'grammy'

const bot = new Bot('offline-example')
const commands = new Composer()
bot.use(commands)
commands.command('echo', ctx => ctx.reply(ctx.match))
bot.on('message:text', ctx => ctx.reply('Received'))
```

Run these commands from the YASA-Engine root with the project dependencies installed.

```sh
node --require tsx/cjs src/main.ts --language typescript --analyzer GrammyAnalyzer --sourcePath ./sample --checkerIds grammy_messages --dumpEntrypoint --report ./routes
node --require tsx/cjs src/main.ts --language typescript --analyzer GrammyAnalyzer --sourcePath ./sample --checkerIds grammy_messages --report ./messages
```

The first command lists both handlers in `routes/entrypoints.json`. The second writes one record to `messages/grammy-messages.json`. The `command:echo` handler passes `ctx.match` to `ctx.reply` on line 6. The other handler sends a fixed reply. Add `--dumpCG` to the second command to inspect the call graph.

## Scope

- Registrations include `command`, `on`, `hears`, `callbackQuery` and `use`. Chained filters retain their parent labels. A standalone `Composer` contributes handlers only when mounted on a bot. `ONLY_CUSTOM` disables automatic collection.
- The checker tracks message text from `ctx.message.text` and `ctx.msg.text`, matches from `ctx.match`, and callback data from `ctx.callbackQuery.data`. It inspects the first argument of `ctx.reply` and `ctx.editMessageText` and the second of `ctx.api.sendMessage`.
- Each record describes a possible input-to-reply dependency and includes the route, handler, source fields, output method and call location. The analyzer considers each registered handler independently. It does not simulate middleware ordering or which updates reach a handler at runtime. Unresolved selectors are labeled `<dynamic>`.

Run the offline integration tests with `npx mocha --require tsx/cjs test/javascript/test-grammy-analyzer.ts`.
