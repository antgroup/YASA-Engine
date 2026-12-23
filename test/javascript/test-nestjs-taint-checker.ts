import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const {
  parseTsConstructorParam,
  extractConstructorParamText,
} = require('../../src/engine/analyzer/javascript/nestjs/entrypoint-collector/nestjs-di-resolver')

const NESTJS_RULE_CONFIG = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_nestjs.json')

interface ScanOutcome {
  entryPoints: any[]
  findings: any[]
}

async function runNestjsProjectScan(
  files: Record<string, string>,
  options: { entryPointMode?: string } = {}
): Promise<ScanOutcome> {
  const projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-nestjs-test-'))
  const prevMaindir = Config.maindir
  const prevMaindirPrefix = Config.maindirPrefix
  const prevLanguage = Config.language
  const prevAnalyzer = Config.analyzer
  const prevEntryPointMode = Config.entryPointMode
  const prevRuleConfigFile = Config.ruleConfigFile
  const prevCheckerIds = Config.checkerIds

  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(projectDir, relPath)
      fs.mkdirSync(path.dirname(fullPath), { recursive: true })
      fs.writeFileSync(fullPath, content, 'utf8')
    }

    const normalizedDir = projectDir.replace(/\\/g, '/')
    Config.maindir = `${normalizedDir}/`
    Config.maindirPrefix = normalizedDir
    Config.language = 'javascript'
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.entryPointMode = options.entryPointMode || 'BOTH'
    Config.ruleConfigFile = NESTJS_RULE_CONFIG
    Config.checkerIds = ['taint_flow_nestjs_input']
    BasicRuleHandler.initRules()

    const analyzer = new JsAnalyzer({
      language: 'javascript',
      analyzer: 'JavaScriptAnalyzer',
      checkerIds: ['taint_flow_nestjs_input'],
      checkerPackIds: [],
      ruleConfigFile: NESTJS_RULE_CONFIG,
      entryPointMode: Config.entryPointMode,
    })

    await analyzer.analyzeProject(projectDir)

    const { resultManager } = analyzer.getCheckerManager()
    const findings = resultManager.getFindings().taintflow || []
    return {
      entryPoints: analyzer.entryPoints || [],
      findings,
    }
  } finally {
    Config.maindir = prevMaindir
    Config.maindirPrefix = prevMaindirPrefix
    Config.language = prevLanguage
    Config.analyzer = prevAnalyzer
    Config.entryPointMode = prevEntryPointMode
    Config.ruleConfigFile = prevRuleConfigFile
    Config.checkerIds = prevCheckerIds
    fs.rmSync(projectDir, { recursive: true, force: true })
  }
}

describe('NestJS DI signature parser helpers', () => {
  it('extracts constructor parameter text and parses TS parameter properties with decorators', () => {
    const snippet = `
      constructor(
        private readonly usersService: UsersService,
        @Inject('CMD_RUNNER') private runner: RunnerPort,
        logger: LoggerService,
      ) {
        this.logger = logger;
      }
    `
    const paramText = extractConstructorParamText(snippet)
    assert.ok(paramText.includes('usersService: UsersService'))
    assert.deepStrictEqual(parseTsConstructorParam('private readonly usersService: UsersService'), {
      paramName: 'usersService',
      typeName: 'UsersService',
      isPropertyParam: true,
    })
    assert.deepStrictEqual(parseTsConstructorParam("@Inject('CMD_RUNNER') private runner: RunnerPort"), {
      paramName: 'runner',
      typeName: 'RunnerPort',
      isPropertyParam: true,
      injectToken: 'CMD_RUNNER',
    })
    assert.deepStrictEqual(parseTsConstructorParam('logger: LoggerService'), {
      paramName: 'logger',
      typeName: 'LoggerService',
      isPropertyParam: false,
    })
  })
})

describe('NestJS Framework Adapter end-to-end tests', function () {
  this.timeout(30000)

  let savedPreprocessReady: boolean

  beforeEach(() => {
    savedPreprocessReady = BasicRuleHandler.getPreprocessReady()
  })

  afterEach(() => {
    BasicRuleHandler.setPreprocessReady(savedPreprocessReady)
  })

  it('detects HTTP @Controller route entrypoints and @Query/@Body/@Param/@Headers/@Req/@UploadedFile taint flows', async () => {
    const { entryPoints, findings } = await runNestjsProjectScan({
      'src/users.controller.ts': `
        import { Controller, Get, Post, Put, Delete, Query, Body, Param, Headers, Req, UploadedFile } from '@nestjs/common';
        import { exec } from 'child_process';
        import * as fs from 'fs';
        import axios from 'axios';

        @Controller('users')
        export class UsersController {
          @Get('search')
          search(@Query('cmd') cmd: string) {
            return exec(cmd);
          }

          @Post('eval')
          runScript(@Body() payload: any) {
            return eval(payload.code);
          }

          @Put(':file')
          readDoc(@Param('file') file: string) {
            return fs.readFileSync(file);
          }

          @Delete('fetch')
          proxy(@Headers('x-target') target: string) {
            return axios.get(target);
          }

          @Post('upload')
          upload(@UploadedFile() file: any, @Req() req: any) {
            fs.writeFileSync(file.originalname, req.body);
          }

          private internalHelper(x: string) {
            return exec(x);
          }
        }
      `,
    })

    const epNames = entryPoints.map((e) => e.functionName).sort()
    assert.deepStrictEqual(epNames, ['proxy', 'readDoc', 'runScript', 'search', 'upload'])
    assert.ok(entryPoints.every((e) => e.attribute === 'HTTP'))
    assert.ok(findings.length >= 5, `expected >= 5 findings across HTTP verbs, got ${findings.length}`)
    assert.ok(findings.some((f) => f.ruleName?.includes('exec')))
    assert.ok(findings.some((f) => f.ruleName?.includes('eval')))
    assert.ok(findings.some((f) => f.ruleName?.includes('fs.readFileSync')))
    assert.ok(findings.some((f) => f.ruleName?.includes('axios.get')))
    assert.ok(findings.some((f) => f.ruleName?.includes('fs.writeFileSync')))
  })

  it('tracks cross-file 3-hop NestJS constructor DI taint flow (Controller -> Service -> Repository -> Sink)', async () => {
    const { entryPoints, findings } = await runNestjsProjectScan({
      'src/users.repository.ts': `
        import { Injectable } from '@nestjs/common';
        import { exec } from 'child_process';

        @Injectable()
        export class UsersRepository {
          executeRaw(cmd: string) {
            return exec(cmd);
          }
        }
      `,
      'src/users.service.ts': `
        import { Injectable } from '@nestjs/common';
        import { UsersRepository } from './users.repository';

        @Injectable()
        export class UsersService {
          constructor(private readonly usersRepo: UsersRepository) {}

          runUserTask(input: string) {
            return this.usersRepo.executeRaw(input);
          }
        }
      `,
      'src/users.controller.ts': `
        import { Controller, Get, Query } from '@nestjs/common';
        import { UsersService } from './users.service';

        @Controller('users')
        export class UsersController {
          constructor(private readonly usersService: UsersService) {}

          @Get('task')
          triggerTask(@Query('cmd') cmd: string) {
            return this.usersService.runUserTask(cmd);
          }
        }
      `,
    })

    assert.strictEqual(entryPoints.length, 1)
    assert.strictEqual(entryPoints[0].functionName, 'triggerTask')
    assert.strictEqual(entryPoints[0].funcReceiverType, 'UsersController')
    assert.ok(findings.length >= 1, `expected cross-file 3-hop DI finding, got ${findings.length}`)
    assert.ok(findings.some((f) => f.ruleName?.includes('exec')))
  })

  it('resolves @Inject(TOKEN) custom provider bindings declared in @Module({ providers })', async () => {
    const { findings } = await runNestjsProjectScan({
      'src/shell-runner.service.ts': `
        import { Injectable } from '@nestjs/common';
        import { execSync } from 'child_process';

        @Injectable()
        export class ShellRunnerService {
          run(command: string) {
            return execSync(command);
          }
        }
      `,
      'src/app.module.ts': `
        import { Module } from '@nestjs/common';
        import { ShellRunnerService } from './shell-runner.service';
        import { RunnerController } from './runner.controller';

        @Module({
          controllers: [RunnerController],
          providers: [
            { provide: 'CMD_RUNNER', useClass: ShellRunnerService },
          ],
        })
        export class AppModule {}
      `,
      'src/runner.controller.ts': `
        import { Controller, Post, Body, Inject } from '@nestjs/common';

        @Controller('runner')
        export class RunnerController {
          constructor(@Inject('CMD_RUNNER') private readonly runner: any) {}

          @Post('exec')
          execCmd(@Body('cmd') cmd: string) {
            return this.runner.run(cmd);
          }
        }
      `,
    })

    assert.ok(findings.length >= 1, `expected @Inject token DI finding, got ${findings.length}`)
    assert.ok(findings.some((f) => f.ruleName?.includes('execSync')))
  })

  it('supports GraphQL @Resolver, WebSocket @WebSocketGateway, and Microservice @MessagePattern/@GrpcMethod', async () => {
    const { entryPoints, findings } = await runNestjsProjectScan({
      'src/users.resolver.ts': `
        import { Resolver, Query, Mutation, Args } from '@nestjs/graphql';
        import { exec } from 'child_process';

        @Resolver('User')
        export class UsersResolver {
          @Query()
          findUser(@Args('filter') filter: string) {
            return eval(filter);
          }

          @Mutation()
          runJob(@Args('cmd') cmd: string) {
            return exec(cmd);
          }
        }
      `,
      'src/events.gateway.ts': `
        import { WebSocketGateway, SubscribeMessage, MessageBody } from '@nestjs/websockets';

        @WebSocketGateway()
        export class EventsGateway {
          @SubscribeMessage('eval_msg')
          handleEval(@MessageBody() data: string) {
            return eval(data);
          }
        }
      `,
      'src/math.microservice.ts': `
        import { Controller } from '@nestjs/common';
        import { MessagePattern, Payload } from '@nestjs/microservices';
        import { execSync } from 'child_process';

        @Controller()
        export class MathMicroservice {
          @MessagePattern({ cmd: 'run' })
          handleRpc(@Payload() payload: string) {
            return execSync(payload);
          }
        }
      `,
    })

    const attrs = new Set(entryPoints.map((e) => e.attribute))
    assert.ok(attrs.has('GraphQL'))
    assert.ok(attrs.has('WebSocket'))
    assert.ok(attrs.has('RPC'))
    assert.strictEqual(entryPoints.length, 4)
    assert.ok(findings.length >= 4, `expected >= 4 multi-protocol findings, got ${findings.length}`)
  })

  it('supports Middleware, Guard (ExecutionContext.switchToHttp().getRequest()), Pipe, and createParamDecorator', async () => {
    const { entryPoints, findings } = await runNestjsProjectScan({
      'src/current-user.decorator.ts': `
        import { createParamDecorator } from '@nestjs/common';

        export const CurrentUser = createParamDecorator((data, ctx) => {
          return ctx.switchToHttp().getRequest().user;
        });
      `,
      'src/profile.controller.ts': `
        import { Controller, Get } from '@nestjs/common';
        import * as fs from 'fs';
        import { CurrentUser } from './current-user.decorator';

        @Controller('profile')
        export class ProfileController {
          @Get('avatar')
          getAvatar(@CurrentUser() user: any) {
            return fs.readFileSync(user.avatarPath);
          }
        }
      `,
      'src/audit.middleware.ts': `
        import { Injectable, NestMiddleware } from '@nestjs/common';
        import { exec } from 'child_process';

        @Injectable()
        export class AuditMiddleware implements NestMiddleware {
          use(req: any, res: any, next: any) {
            exec(req.headers['x-trace']);
            next();
          }
        }
      `,
      'src/auth.guard.ts': `
        import { Injectable, CanActivate } from '@nestjs/common';

        @Injectable()
        export class AuthGuard implements CanActivate {
          canActivate(context: any) {
            const req = context.switchToHttp().getRequest();
            return eval(req.query.expr);
          }
        }
      `,
      'src/parse.pipe.ts': `
        import { Injectable, PipeTransform } from '@nestjs/common';

        @Injectable()
        export class UnsafePipe implements PipeTransform {
          transform(value: any) {
            return eval(value);
          }
        }
      `,
    })

    const attrs = new Set(entryPoints.map((e) => e.attribute))
    assert.ok(attrs.has('HTTP'))
    assert.ok(attrs.has('Middleware'))
    assert.ok(attrs.has('Guard'))
    assert.ok(attrs.has('Pipe'))
    assert.ok(findings.length >= 4, `expected >= 4 findings across custom decorator & lifecycle components, got ${findings.length}`)
  })

  it('supports aliased and namespace @nestjs/common imports', async () => {
    const { entryPoints, findings } = await runNestjsProjectScan({
      'src/aliased.controller.ts': `
        import { Controller as Ctrl, Get as HttpGet, Query as Q } from '@nestjs/common';
        import { exec } from 'child_process';

        @Ctrl('aliased')
        export class AliasedController {
          @HttpGet('ping')
          ping(@Q('host') host: string) {
            return exec(host);
          }
        }
      `,
      'src/ns.controller.ts': `
        import * as nest from '@nestjs/common';

        @nest.Controller('ns')
        export class NsController {
          @nest.Post('eval')
          run(@nest.Body('expr') expr: string) {
            return eval(expr);
          }
        }
      `,
    })

    assert.strictEqual(entryPoints.length, 2)
    assert.ok(findings.length >= 2)
  })

  it('isolates false positives: rejects non-NestJS decorators, @Res()/@Next(), and honors ONLY_CUSTOM mode', async () => {
    // 1. Non-NestJS decorators without @nestjs/* import
    const fakeResult = await runNestjsProjectScan({
      'src/fake.controller.ts': `
        function Controller(_p?: string) { return (t: any) => t; }
        function Get(_p?: string) { return (_t: any, _k: any) => {}; }
        function Query(_p?: string) { return (_t: any, _k: any, _i: any) => {}; }

        @Controller('fake')
        export class FakeController {
          @Get('run')
          run(@Query('cmd') cmd: string) {
            return eval(cmd);
          }
        }
      `,
    })
    assert.strictEqual(fakeResult.entryPoints.length, 0)
    assert.strictEqual(fakeResult.findings.length, 0)

    // 2. @Res() / @Next() should NOT be marked as untrusted user input
    const resOnlyResult = await runNestjsProjectScan({
      'src/res-only.controller.ts': `
        import { Controller, Get, Res, Next } from '@nestjs/common';

        @Controller('safe')
        export class SafeController {
          @Get('ping')
          ping(@Res() res: any, @Next() next: any) {
            eval(res);
            eval(next);
          }
        }
      `,
    })
    assert.strictEqual(resOnlyResult.entryPoints.length, 1)
    assert.strictEqual(resOnlyResult.findings.length, 0)

    // 3. ONLY_CUSTOM mode skips NestJS auto-collection
    const onlyCustomResult = await runNestjsProjectScan(
      {
        'src/custom.controller.ts': `
          import { Controller, Get, Query } from '@nestjs/common';

          @Controller('c')
          export class CustomController {
            @Get('run')
            run(@Query('cmd') cmd: string) {
              return eval(cmd);
            }
          }
        `,
      },
      { entryPointMode: 'ONLY_CUSTOM' }
    )
    assert.strictEqual(onlyCustomResult.entryPoints.length, 0)
    assert.strictEqual(onlyCustomResult.findings.length, 0)
  })
})
