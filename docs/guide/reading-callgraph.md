# 如何阅读 YASA 调用图并定位源码

在 YASA 调用图中，查看边上的 `callSite.loc` 可以找到**调用位置**，查看节点上的 `funcDef.loc` 可以找到**函数定义**。

下面用一个 PHP 示例，从 `callgraph.json` 找出 `packBox()` 调用 `stamp()` 的两处位置，再运行程序，看看为什么会打印四次 `tick`。

## 1. 导出调用图

本文使用 Node.js 22 和 npm 10。请在 **YASA-Engine 仓库根目录** 执行所有命令。最后一步需要 PHP 8.4 CLI 来对照运行结果。

### 编译 YASA-Engine

如果已经编译过当前版本，可直接创建示例文件。首次编译请使用干净的仓库副本，因为 `npm ci` 会重建 `node_modules`。本例只导出 PHP 调用图，可以跳过依赖的安装脚本。

```sh
npm ci --ignore-scripts
node node_modules/typescript/bin/tsc -p .
```

### 创建示例文件

新建 `cg-demo` 目录，将以下代码保存为 `cg-demo/demo.php`。从第一行的 `<?php` 开始复制，保留换行和缩进，方便稍后核对行号和列号。

```php
<?php
function stamp() { echo "tick "; }
function packBox() {
    stamp();
    stamp();
}
packBox();
packBox();
```

### 生成 `callgraph.json`

用 `--dumpCG` 导出调用图。这里把报告写到与 `cg-demo` 同级的新目录 `cg-out`。

> **注意**　请为 `--report` 选择尚不存在的路径。如果该路径指向已有文件，YASA 会删除该文件并创建同名目录。

```sh
node dist/main.js cg-demo --language php --dumpCG --report cg-out
```

检查 `cg-out/callgraph.json` 是否已生成。运行这个示例时，你可能会看到日志提示 `EntryPoints are not found`，或在分析概览中看到 `Findings` 为 0。此时仍可在导出的文件中找到调用边。

## 2. 找到 `packBox()` 调用 `stamp()` 的位置

`callgraph.json` 中的 `nodes` 以节点 ID 为键，`edges` 以边 ID 为键。先在 `nodes` 中找到两个函数，再到 `edges` 中筛选从 `packBox` 指向 `stamp` 的边。

| 要查什么 | 怎样定位 |
| --- | --- |
| 谁发起调用 | 用 `sourceNodeId` 查找调用者节点 |
| 调用了谁 | 用 `targetNodeId` 查找被调用者节点 |
| 在哪个文件里调用 | 读取边上的 `callSite.loc.sourcefile` |
| 调用从哪一行、哪一列开始 | 读取 `callSite.loc.start` 下的 `line` 和 `column` |

将以下脚本保存为仓库根目录下的 `read-cg.cjs`。有些节点没有函数名，另一些可能重名。脚本会检查每个函数名是否恰好匹配一个节点，再用这两个节点的 ID 筛选调用边。

```js
const fs = require('node:fs')
const path = require('node:path')
const graph = JSON.parse(fs.readFileSync('cg-out/callgraph.json', 'utf8'))

function nodeId(name) {
  const matches = Object.entries(graph.nodes).filter(([, node]) => node.funcDef?.name === name)
  if (matches.length !== 1) {
    throw new Error(name + ' 匹配到 ' + matches.length + ' 个节点，请核对函数定义位置')
  }
  return matches[0][0]
}

const from = nodeId('packBox')
const to = nodeId('stamp')
const calls = Object.values(graph.edges).filter(
  edge => edge.sourceNodeId === from && edge.targetNodeId === to
)

if (!calls.length) throw new Error('未找到 packBox 到 stamp 的调用边')
for (const edge of calls) {
  const loc = edge.callSite?.loc
  const start = loc?.start
  if (!loc?.sourcefile || !Number.isInteger(start?.line) || !Number.isInteger(start?.column)) {
    console.log('packBox -> stamp  位置未知')
    continue
  }
  const file = path.relative(process.cwd(), loc.sourcefile).split(path.sep).join('/')
  console.log('packBox -> stamp  ' + file + ':' + start.line + ':' + start.column)
}
```

保存文件后，在仓库根目录运行脚本。

```sh
node read-cg.cjs
```

输出按 `文件路径:行号:列号` 标出两处调用，顺序可能不同。

```text
packBox -> stamp  cg-demo/demo.php:4:5
packBox -> stamp  cg-demo/demo.php:5:5
```

打开 `cg-demo/demo.php`，可以看到两处 `stamp()` 调用分别位于第 4 行和第 5 行，都从第 5 列开始。函数定义在第 2 行。

这两条边的 `sourceNodeId` 和 `targetNodeId` 完全相同，区别在于调用位置。**如果只按这两个 ID 去重，就会丢掉一处调用。**

## 3. 对照调用位置与执行次数

用 PHP 运行同一个文件，数一数输出中有几个 `tick`。

```sh
php -n cg-demo/demo.php
```

程序会打印 `tick tick tick tick`。文件末尾调用了两次 `packBox()`，每次都会执行第 4 行和第 5 行的 `stamp()`，所以一共打印四次。

现在让 `packBox()` 只执行一次，看看调用图有什么变化。

1. 删去 `demo.php` 最后一行的 `packBox();`，再次运行 PHP。输出变为 `tick tick`。
2. 重新执行导出命令，把 `--report cg-out` 改为 `--report cg-once`，确保 `cg-once` 是新目录。
3. 把 `read-cg.cjs` 里的文件路径改为 `cg-once/callgraph.json`，再运行 `node read-cg.cjs`。

这次，`stamp()` 只执行了两次。调用图中仍能找到第 4 行和第 5 行，因为这两处源码都没有改动。

## 常见问题

**没有生成 `callgraph.json`**

确认当前目录下有 `dist/main.js`，再检查导出日志中的报告路径和 PHP 解析信息。重试时换一个新目录，避免读到旧报告。

**函数名匹配到 0 个节点**

核对函数名的拼写和大小写，确认输入目录包含目标文件，并检查 `read-cg.cjs` 是否读取了刚导出的报告。

**同一个函数名匹配到多个节点**

用候选节点的 `funcDef.loc.sourcefile` 和 `funcDef.loc.start.line` 核对定义所在的文件和行号。确认是要查的函数后，再用它的节点 ID 筛选。

**找到了两个节点，却没有找到调用边**

先核对调用方向和输入目录，再将 `--dumpCG` 换成 `--dumpAllCG`，把结果导出到另一个新目录。对照两份报告和源码，判断这次调用能否发生。

**脚本显示“位置未知”**

这条边缺少完整的文件名、行号或列号。保留两端的节点 ID，回到源码核对。函数定义行只能告诉你函数写在哪里，无法替代调用位置。
