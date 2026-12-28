import { describe, it, afterEach } from 'mocha'
import * as assert from 'assert'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'

const config = require('../../src/config')
const JsAnalyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')

interface FindingLike {
  type?: string
  sinkRule?: string
  ruleName?: string
  line?: number
  trace?: Array<{ tag?: string; affectedNodeName?: string; line?: number | number[] }>
}

const tempDirs: string[] = []

function makeTempJsFile(code: string, filename = 'server.js'): { dir: string; filePath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-js-ws-'))
  tempDirs.push(dir)
  const filePath = path.join(dir, filename)
  fs.writeFileSync(filePath, code, 'utf8')
  return { dir, filePath }
}

async function analyzeJsWebSocketWithMeta(
  code: string,
  options?: { filename?: string; checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<{ findings: FindingLike[]; entryPoints: any[] }> {
  const { dir, filePath } = makeTempJsFile(code, options?.filename ?? 'server.js')
  const prevRuleConfigFile = config.ruleConfigFile
  const prevCheckerIds = config.checkerIds
  const prevCheckerPackIds = config.checkerPackIds
  const prevLanguage = config.language
  const prevAnalyzer = config.analyzer
  const prevMaindirPrefix = config.maindirPrefix
  const prevEntryPointMode = config.entryPointMode

  try {
    config.ruleConfigFile = path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js.json')
    config.checkerIds = options?.checkerIds ?? ['taint_flow_js_websocket_input']
    config.checkerPackIds = options?.checkerPackIds ?? []
    config.language = 'javascript'
    config.analyzer = 'JavaScriptAnalyzer'
    config.maindirPrefix = dir
    config.entryPointMode = 'BOTH'
    BasicRuleHandler.setPreprocessReady(false)

    const analyzer = new JsAnalyzer({
      ...config,
      language: 'javascript',
      checkerIds: config.checkerIds,
      checkerPackIds: config.checkerPackIds,
      examineIssues: true,
      mode: { intra: true },
      sanity: true,
    })

    const res = await analyzer.analyzeSingleFile(code, filePath)
    return {
      findings: (res?.taintflow ?? []) as FindingLike[],
      entryPoints: analyzer.entryPoints ?? [],
    }
  } finally {
    config.ruleConfigFile = prevRuleConfigFile
    config.checkerIds = prevCheckerIds
    config.checkerPackIds = prevCheckerPackIds
    config.language = prevLanguage
    config.analyzer = prevAnalyzer
    config.maindirPrefix = prevMaindirPrefix
    config.entryPointMode = prevEntryPointMode
  }
}

async function analyzeJsWebSocket(
  code: string,
  options?: { filename?: string; checkerIds?: string[]; checkerPackIds?: string[] }
): Promise<FindingLike[]> {
  const { findings } = await analyzeJsWebSocketWithMeta(code, options)
  return findings
}

describe('js-websocket-taint-checker 端到端测试 (real parser + JavaScriptAnalyzer)', function () {
  this.timeout(120000)

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('正例1: ws WebSocketServer 嵌套 connection -> message 流入 child_process.exec 应检出', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const cp = require('child_process');

const wss = new WebSocketServer({ port: 8080 });
wss.on('connection', (ws, req) => {
  ws.on('message', (data) => {
    cp.exec('ping ' + data.toString());
  });
});
`
    const findings = await analyzeJsWebSocket(code)
    assert.ok(findings.length >= 1, `期望检出 >=1 条 child_process.exec finding，实际 ${findings.length}`)
    assert.ok(
      findings.some((f) => f.sinkRule?.includes('exec')),
      `应命中 exec sink，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`
    )
  })

  it('正例2: ws.Server 嵌套 connection -> message 流入 fs.readFileSync 与 eval 应检出', async () => {
    const code = `
const WebSocket = require('ws');
const fs = require('fs');

const wss = new WebSocket.Server({ port: 8081 });
wss.on('connection', function (ws) {
  ws.on('message', function (msg) {
    fs.readFileSync(msg);
    eval(msg);
  });
});
`
    const findings = await analyzeJsWebSocket(code)
    const rules = findings.map((f) => f.sinkRule || '')
    assert.ok(rules.some((r) => r.includes('readFileSync')), `应命中 fs.readFileSync，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.some((r) => r.includes('eval')), `应命中 eval，实际: ${JSON.stringify(rules)}`)
  })

  it('正例3: ws connection 回调中自定义形参名 upgradeReq.url 与 upgradeReq.headers 流入 SSRF/文件读取应检出', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const fs = require('fs');
const axios = require('axios');

const wss = new WebSocketServer({ port: 8082 });
wss.on('connection', (ws, upgradeReq) => {
  const targetUrl = upgradeReq.url;
  axios.get(targetUrl);
  ws.on('message', () => {
    const hdr = upgradeReq.headers;
    fs.readFileSync(hdr);
  });
});
`
    const findings = await analyzeJsWebSocket(code)
    const rules = findings.map((f) => f.sinkRule || '')
    assert.ok(rules.some((r) => r.includes('axios.get')), `应命中 axios.get，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.some((r) => r.includes('readFileSync')), `应命中 fs.readFileSync，实际: ${JSON.stringify(rules)}`)
  })

  it('正例4: ws 具名回调函数 (handleConn -> handleMsg) 应准确标源并检出命令注入', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const child_process = require('child_process');

const wss = new WebSocketServer({ port: 8083 });

function handleMessage(rawPayload) {
  child_process.exec(rawPayload);
}

function handleConnection(client) {
  client.on('message', handleMessage);
}

wss.on('connection', handleConnection);
`
    const findings = await analyzeJsWebSocket(code)
    assert.ok(findings.length >= 1, `具名回调应检出 >=1 条 finding，实际 ${findings.length}`)
    assert.ok(findings.some((f) => f.sinkRule?.includes('exec')))
  })

  it('正例5: socket.io require("socket.io")(server) 嵌套 connection -> socket.on("cmd") 流入 child_process.exec 应检出', async () => {
    const code = `
const http = require('http');
const ioFactory = require('socket.io');
const cp = require('child_process');

const server = http.createServer();
const io = ioFactory(server);

io.on('connection', (socket) => {
  socket.on('cmd', (payload) => {
    cp.exec(payload);
  });
});
`
    const findings = await analyzeJsWebSocket(code)
    assert.ok(findings.length >= 1, `socket.io cmd 事件应检出 >=1 条 finding，实际 ${findings.length}`)
    assert.ok(findings.some((f) => f.sinkRule?.includes('exec')))
  })

  it('正例6: socket.io socket.handshake.query / headers / auth 流入 sink 应检出', async () => {
    const code = `
const { Server } = require('socket.io');
const fs = require('fs');
const axios = require('axios');

const io = new Server(3000);
io.on('connection', (socket) => {
  const q = socket.handshake.query;
  const h = socket.handshake.headers;
  const a = socket.handshake.auth;
  fs.readFileSync(q);
  axios.get(h);
  eval(a);
});
`
    const findings = await analyzeJsWebSocket(code)
    const rules = findings.map((f) => f.sinkRule || '')
    assert.ok(rules.some((r) => r.includes('readFileSync')), `handshake.query 应命中 readFileSync，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.some((r) => r.includes('axios.get')), `handshake.headers 应命中 axios.get，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.some((r) => r.includes('eval')), `handshake.auth 应命中 eval，实际: ${JSON.stringify(rules)}`)
  })

  it('正例7: TypeScript import { WebSocketServer } from "ws" 与 import { Server } from "socket.io" 应检出', async () => {
    const code = `
import { WebSocketServer } from 'ws';
import { Server as SocketIOServer } from 'socket.io';
import * as fs from 'fs';
import * as cp from 'child_process';

const wss = new WebSocketServer({ port: 9001 });
wss.on('connection', (ws: any) => {
  ws.on('message', (data: Buffer) => {
    fs.readFileSync(data.toString());
  });
});

const io = new SocketIOServer(9002);
io.of('/admin').on('connection', (socket: any) => {
  socket.on('runTask', (cmd: string) => {
    cp.exec(cmd);
  });
});
`
    const findings = await analyzeJsWebSocket(code, { filename: 'ws-server.ts' })
    const rules = findings.map((f) => f.sinkRule || '')
    assert.ok(rules.some((r) => r.includes('readFileSync')), `TS ws 应命中 fs.readFileSync，实际: ${JSON.stringify(rules)}`)
    assert.ok(rules.some((r) => r.includes('exec')), `TS socket.io 应命中 child_process.exec，实际: ${JSON.stringify(rules)}`)
  })

  it('负例1: 普通 EventEmitter.on("message") 不应误采为 WebSocket 污点源 (0 误报)', async () => {
    const code = `
const { EventEmitter } = require('events');
const cp = require('child_process');

const bus = new EventEmitter();
bus.on('connection', (client) => {
  client.on('message', (data) => {
    cp.exec(data);
  });
});
bus.on('message', (msg) => {
  eval(msg);
});
`
    const findings = await analyzeJsWebSocket(code)
    assert.strictEqual(findings.length, 0, `EventEmitter 不应误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例2: 同文件同时引入 ws 与 EventEmitter 时，普通 EventEmitter 事件不应误报', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const { EventEmitter } = require('events');
const cp = require('child_process');

const wss = new WebSocketServer({ port: 8088 });
const localBus = new EventEmitter();

localBus.on('connection', (peer) => {
  peer.on('message', (msg) => {
    cp.exec(msg);
  });
});
`
    const findings = await analyzeJsWebSocket(code)
    assert.strictEqual(findings.length, 0, `同文件内的 EventEmitter 不应误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('负例3: WebSocket 回调内部向 sink 传入纯常量参数应 0 误报', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const cp = require('child_process');
const fs = require('fs');

const wss = new WebSocketServer({ port: 8089 });
wss.on('connection', (ws) => {
  ws.on('message', (data) => {
    const _len = data.length;
    cp.exec('uname -a');
    fs.readFileSync('/etc/hostname');
  });
});
`
    const findings = await analyzeJsWebSocket(code)
    assert.strictEqual(findings.length, 0, `常量参数 sink 应 0 误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`)
  })

  it('默认规则包集成: 通过 taint-flow-javascript-default pack 应无缝打通 WebSocket 污点检测', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const cp = require('child_process');

const wss = new WebSocketServer({ port: 8090 });
wss.on('connection', (ws) => {
  ws.on('message', (payload) => {
    cp.exec(payload);
  });
});
`
    const findings = await analyzeJsWebSocket(code, {
      checkerIds: [],
      checkerPackIds: ['taint-flow-javascript-default'],
    })
    assert.ok(findings.length >= 1, `taint-flow-javascript-default 应检出 WebSocket finding，实际 ${findings.length}`)
  })

  it('对抗回归 FP3: 内层嵌套函数同名形参遮蔽 (data) 传入安全值应 0 误报', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const fs = require('fs');
const path = require('path');

const wss = new WebSocketServer({ port: 8091 });
wss.on('connection', (ws) => {
  ws.on('message', (data) => {
    const _len = data.length;
    function readSafeConfig(data) {
      return fs.readFileSync(data);
    }
    const readSafeArrow = (data) => fs.readFileSync(data);
    readSafeConfig(path.resolve('/etc/hostname'));
    readSafeArrow(path.resolve('/etc/hosts'));
  });
});
`
    const findings = await analyzeJsWebSocket(code)
    assert.strictEqual(
      findings.length,
      0,
      `内层同名形参遮蔽不应误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`
    )
  })

  it('对抗回归 FP4: 回调内重赋值 data = path.resolve("/etc/hostname") 后流入 fs.readFileSync 应 0 误报', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const fs = require('fs');
const path = require('path');

const wss = new WebSocketServer({ port: 8092 });
wss.on('connection', (ws) => {
  ws.on('message', (data) => {
    data = path.resolve('/etc/hostname');
    fs.readFileSync(data);
  });
});
`
    const findings = await analyzeJsWebSocket(code)
    assert.strictEqual(
      findings.length,
      0,
      `重赋值为干净 path.resolve() 后不应误报，实际: ${JSON.stringify(findings.map((f) => f.sinkRule))}`
    )
  })

  it('对抗回归 FN1: ESM 默认导入 import WebSocket from "ws" + new WebSocket.Server(...) 应检出', async () => {
    const code = `
import WebSocket from 'ws';
import * as cp from 'child_process';

const wss = new WebSocket.Server({ port: 8093 });
wss.on('connection', (ws: any) => {
  ws.on('message', (data: Buffer) => {
    cp.exec('echo ' + data.toString());
  });
});
`
    const findings = await analyzeJsWebSocket(code, { filename: 'esm-default-ws.ts' })
    assert.ok(findings.length >= 1, `ESM 默认导入 WebSocket.Server 应检出 >=1 条 finding，实际 ${findings.length}`)
    assert.ok(findings.some((f) => f.sinkRule?.includes('exec')))
  })

  it('性能/去重回归: 单文件 WebSocket 扫描仅运行 1 个 entrypoint，避免整文件重复执行 2 遍', async () => {
    const code = `
const { WebSocketServer } = require('ws');
const cp = require('child_process');

const wss = new WebSocketServer({ port: 8094 });
wss.on('connection', (ws) => {
  ws.on('message', (payload) => {
    cp.exec(payload);
  });
});
`
    const { findings, entryPoints } = await analyzeJsWebSocketWithMeta(code, { filename: 'single-ep.js' })
    assert.ok(findings.length >= 1, '应检出 WebSocket 命令注入 finding')
    assert.strictEqual(
      entryPoints.length,
      1,
      `单文件仅应运行 1 个去重 entrypoint，实际 ${entryPoints.length}: ${JSON.stringify(entryPoints.map((e) => ({ type: e.type, filePath: e.filePath, attr: e.attribute })))}`
    )
  })
})
