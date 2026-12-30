# JavaScript/TypeScript 归档解包路径穿越检测器（Zip-Slip / Tar-Slip, CWE-22）

关联 Issue：`antgroup/YASA-Engine#63`（`【OSCP】YASA-漏洞检出适配开发`）

## 1. 背景与目标

本模块在 YASA 中新增面向 JavaScript / TypeScript 生态的独立归档解包路径穿越检测器（Checker ID：`taint_flow_js_zipslip`，检查包 ID：`taint-flow-js-zipslip`），用于补齐仓库在 Zip-Slip / Tar-Slip 检测方向上的 JS/TS 语言能力。

设计遵循以下原则：
1. **导入溯源收敛误报**：仅在文件确认导入归档生态包并涉及 `fs` / `fs/promises` / `fs-extra` / `tar` / `adm-zip` 目标调用时触发检测，避免把普通 `fs.writeFileSync`、配置写入误报为 Zip-Slip。
2. **风险分级与绕过感知**：区分直接写入越界、符号链接/硬链接逃逸、`tar.extract({ preservePaths: true })` 危险解包，以及缺少尾部路径分隔符的弱前缀守卫（`startsWith(dest)` 兄弟目录绕过）。
3. **安全模式抑制**：精确放行锚定分隔符的 `startsWith(root + path.sep)`、`path.relative(...)` 越界校验，以及 `path.basename(...)`（包括其经 `path.join(destDir, safeName)` 传递后）的净化结果。
4. **低侵入接入**：仅在 `checker-config.json` 与 `checker-pack-config.json` 中做增量注册，支持 `ONLY_CUSTOM` 入口模式与既有 `JS_INPUT` / `EXPRESS_INPUT` / `NESTJS_INPUT` 标签兼容。

---

## 2. 架构与文件清单

| 文件 | 职责 |
| --- | --- |
| `src/checker/taint/js/zipslip/zipslip-model.ts` | 归档生态导入溯源、条目变量追踪（含 `RangeStatement` / `for-of` 与回调）、`IfStatement` 边界守卫区间登记、Sink 识别、`path.basename` / `path.join` 安全传播与入口点自动发现 |
| `src/checker/taint/js/zipslip/js-zipslip-checker.ts` | 继承 `TaintChecker`，挂接分析生命周期（`triggerAtStartOfAnalyze`、`triggerAtIdentifier`、`triggerAtMemberAccess`、`triggerAtFunctionCallBefore`、`triggerAtFunctionCallAfter`）并输出 Finding |
| `resource/example-rule-config/rule_config_js_zipslip.json` | 示例规则配置（默认 HTTP 源与 `taint_flow_js_zipslip` 绑定） |
| `resource/checker/checker-config.json` | 注册 `taint_flow_js_zipslip` |
| `resource/checker/checker-pack-config.json` | 注册规则包 `taint-flow-js-zipslip`（含 `taint_flow_js_zipslip`、`callgraph`、`sanitizer`） |
| `test/javascript/test-js-zipslip-checker.ts` | 9 组端到端 Mocha 测试用例 |

---

## 3. 检测能力覆盖

### 3.1 支持的归档生态与路径 API

- **归档包**：`adm-zip`、`unzipper`、`unzip`、`yauzl`、`node-stream-zip`、`jszip`、`tar`、`tar-stream`、`tar-fs`、`decompress`、`decompress-unzip`、`decompress-tar`、`decompress-tarbz2`、`decompress-targz`、`extract-zip`
- **文件系统包**：`fs`、`node:fs`、`fs/promises`、`node:fs/promises`、`fs-extra`
- **路径工具包**：`path`、`node:path`
- **条目污点属性**：`entryName`、`fileName`、`path`、`name`、`linkpath`、`linkname`（支持 `JS_ZIPSLIP_INPUT`、`JS_INPUT`、`EXPRESS_INPUT`、`NESTJS_INPUT` 标签）
- **Sink 方法**：
  - 写入类：`writeFile`、`writeFileSync`、`createWriteStream`、`appendFile`、`appendFileSync`、`mkdir`、`mkdirSync`、`chmod`、`chmodSync`、`unlink`、`unlinkSync`、`open`、`openSync`、`copyFile`、`copyFileSync`、`rename`、`renameSync`、`outputFile`、`outputFileSync`、`ensureFile`、`ensureFileSync`、`ensureDir`、`ensureDirSync`
  - 链接类：`symlink`、`symlinkSync`、`link`、`linkSync`
  - 归档库自带提取：`tar.extract` / `tar.x`（检测 `preservePaths: true`）、`admZip.extractEntryTo`

### 3.2 四类风险等级（`SINK Attribute`）

| 风险类型 | 触发条件 |
| --- | --- |
| `ArchiveZipSlipWrite` | 归档条目路径或外部输入在无强边界守卫下流入文件写入 Sink |
| `ArchiveSymlinkEscape` | 归档条目路径或 `linkname` / `linkpath` 在无强边界守卫下流入 `symlink` / `symlinkSync` / `link` / `linkSync` |
| `ArchiveUnsafeExtract` | `tar.extract` / `tar.x` 显式传入 `{ preservePaths: true }` |
| `ArchiveWeakPrefixGuard` | Sink 仅受未锚定分隔符的 `startsWith(dest)` 保护，可被 `/dest-evil` 等兄弟目录绕过 |

### 3.3 边界守卫与净化矩阵

| 模式 | 分类 | 行为 |
| --- | --- | --- |
| `target.startsWith(root + path.sep)` / `startsWith('/dest/')` | 强守卫 | 抑制写入/链接类 Finding（支持正向块与取反早返回） |
| `const rel = path.relative(dest, target); if (!rel.startsWith('..') && !path.isAbsolute(rel))` | 强守卫 | 抑制 Finding（同样支持 `if (rel.startsWith('..') \|\| ...) return/throw` 早返回） |
| `path.basename(entry.entryName)` 及后续仅含字面量/安全段的 `path.join(destDir, safeName)` | 净化器 | 在返回值 `misc_.zipSlipBasenameSafe` 标记安全并放行 |
| `target.startsWith(resolvedRoot)`（缺少尾部 `/`、`\\` 或 `path.sep`） | 弱前缀守卫 | 报告 `ArchiveWeakPrefixGuard` |
| `includes('..')` / `indexOf('..')` 且未校验 `isAbsolute(...)` | 弱 `..` 校验 | 记录 `weakDotDotGuardRanges`，不视为强边界守卫 |

---

## 4. CLI 使用方式

```bash
node --import tsx src/main.ts \
  --sourcePath <target-project-dir> \
  --language javascript \
  --checkerPackIds taint-flow-js-zipslip \
  --ruleConfigFile resource/example-rule-config/rule_config_js_zipslip.json \
  --report <output-dir>
```

也可以通过 `--checkerIds taint_flow_js_zipslip` 单独启用本检测器，或通过 `--entryPointMode ONLY_CUSTOM` 仅扫描规则配置中显式指定的入口点。

---

## 5. 验证与测试报告

### 5.1 自动化测试与静态检查

| 检查项 | 命令 | 结果 |
| --- | --- | --- |
| Zip-Slip 端到端测试 | `npx mocha --require tsx/cjs test/javascript/test-js-zipslip-checker.ts` | **9 passing, 0 failing** (2s) |
| 既有 JS / Rules / CallArgs 回归 | `npx mocha --require tsx/cjs test/javascript/test-nodejs-cli-taint-checker.ts test/javascript/test-variable-arrow-function-name.ts test/rules-basic-handler/test-match-field.ts test/rules-basic-handler/test-clone-util.ts test/rules-basic-handler/test-sink-util-new-expr.ts test/rules-basic-handler/test-taint-output-strategy.ts test/callargs/test-callargs.ts` | **171 passing, 0 failing** (91ms) |
| 全量 TypeScript 类型检查 | `npx tsc --noEmit --pretty` | **0 errors** |
| 工程双类型检查 | `npm run typecheck` | **0 errors** |
| CommonJS `require()` 校验 | `node check-requires.js` | **1366 require() calls in 214 files, all valid** |
| ESLint（忽略 Windows CRLF prettier） | `npx eslint --rule "prettier/prettier: off" src/checker/taint/js/zipslip/zipslip-model.ts src/checker/taint/js/zipslip/js-zipslip-checker.ts` | **0 errors, 0 warnings** |

9 组端到端测试用例覆盖：
1. `adm-zip` + `path.join` + `fs.writeFileSync` → 检出 `ArchiveZipSlipWrite`
2. `tar-stream` 符号链接逃逸 → 检出 `ArchiveSymlinkEscape`
3. `tar.extract({ preservePaths: true })` 检出 `ArchiveUnsafeExtract`，默认安全配置 0 误报
4. `target.startsWith(resolvedRoot)` 缺分隔符 → 检出 `ArchiveWeakPrefixGuard`
5. `target.startsWith(resolvedRoot + path.sep)` 强守卫 → 0 误报
6. `path.relative()` 守卫与 `path.basename()` + `path.join()` 净化 → 0 误报
7. `unzipper` 条目写入流检出，普通非归档 `fs.writeFileSync` 0 误报
8. `path.resolve()` 穿越与 `AdmZip.extractEntryTo()` 污点条目检出
9. `ONLY_CUSTOM` 入口模式跳过自动收集

### 5.2 真实开源仓库 CLI 实测

使用 `--language javascript --checkerIds taint_flow_js_zipslip --ruleConfigFile resource/example-rule-config/rule_config_js_zipslip.json` 对 7 个真实归档相关开源仓库/版本进行了实测：

| 仓库 / 目录 | 文件数 | 行数 | 自动入口 | 标记源 | 匹配 Sink | Findings | 总耗时 (ms) | 说明 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `beemnet-bee/pack-cli` | 43 | 6,327 | 9 | 0 | 18 | **0** | 9,191 | 使用 `tar-stream` 与 `yauzl`，内置 `resolveWithin` / `validateEntryName` 且跳过符号链接，0 误报 |
| `mafintosh/tar-fs` (HEAD) | 2 | 1,381 | 3 | 417 | 0 | **0** | 67,025 | 已修复版本（含 `inCwd` 与 `validPath`）；因内部使用 `const xfs = opts.fs \|\| fs` 间接别名，当前未将 `xfs.*` 计为 `fs` Sink；同时深层嵌套回调导致 `symbolInterpret` 执行 366,653 次指令 |
| `slingr-stack/zip-service` | 2 | 180 | 3 | 5 | 0 | **0** | 3,447 | 调用 `adm-zip` 读取条目后交给 `svc.files.upload`，无本地 `fs` 写入 Sink，0 误报 |
| `yugasun/yzip` (`src/`) | 1 | 147 | 2 | 0 | 0 | **0** | 2,734 | 仅调用 `zip.extractAllTo(outputPath, overwrite)` |
| `cthackers/adm-zip` (`v0.7.2`, 已修复) | 23 | 5,186 | 0 | 0 | 0 | **0** | 6,332 | 归档库自身实现不导入 `adm-zip`，故自动入口为 0；源码人工核验 `util/utils.js:204` 已采用锚定分隔符的 `startsWith(parent.endsWith(pth.sep) ? parent : parent + pth.sep)` |
| `cthackers/adm-zip` (`v0.4.7`, CVE-2018-1002204) | 15 | 3,894 | 0 | 0 | 0 | **0** | 5,519 | 同上，库自身未触发消费端自动入口；源码核验 `adm-zip.js:343,418` 存在未校验 `Utils.writeFileTo(pth.resolve(targetPath, entry.entryName.toString()), ...)` |
| `ZJONSSON/node-unzipper` (`lib/`, 已修复) | 13 | 1,365 | 0 | 0 | 0 | **0** | 7,561 | 同上，库自身自动入口为 0；源码人工核验 `lib/extract.js:27-29` 使用 `path.relative` 校验阻断越界 |

---

## 6. 已知边界与后续可增强方向

1. **`fs` 别名重绑定**：如 `mafintosh/tar-fs` 中的 `const xfs = opts.fs || fs`，当前仅识别直接导入的 `fs` 命名空间与解构符号，后续可扩展局部别名传播以覆盖 `xfs.createWriteStream` / `xfs.symlink` 等调用。
2. **归档库内部源码扫描**：`adm-zip`、`node-unzipper` 等库自身并不 `require` 同名包，因此默认自动入口不会覆盖库内部提取函数；分析库本身时需配合自定义入口配置与库内部写入 helper 建模。
3. **`zip.extractAllTo()` 风险建模**：目前针对 `adm-zip` 建模了带条目参数的 `extractEntryTo()`，未对依赖库版本安全性的 `extractAllTo()` 报出高误报告警。
4. **深层嵌套回调性能**：在 `tar-fs` 这类多级回调闭合且密集访问 `header.*` 的文件上，符号执行耗时较长（67.0s，366,653 次执行），后续可按条目变量做更细粒度的源去重与闭包收敛。
5. **弱 `..` 校验**：目前 `weakDotDotGuardRanges` 已完成识别与区间记录，暂未单独升级为独立 Sink 属性，避免在混合自定义路径规整逻辑时引入噪声。
