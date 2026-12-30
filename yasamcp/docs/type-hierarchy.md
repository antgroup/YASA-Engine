# Type Hierarchy (`get_type_hierarchy_by_class_name`)

## 概述

`get_type_hierarchy_by_class_name` 是 yasamcp 的类型层级查询工具（OSS26 任务 #142）。它读取 `yasamcp init` 生成的 CodeGraph SQLite 索引，返回指定类或接口的：

- 祖先链 `ancestors`：父类 / 父接口，以及每一跳的 `extends` / `implements` 关系；
- 后代链 `descendants`：子类 / 实现类 / 子接口，以及每一跳的关系、深度、抽象类标记和链上父节点；
- 循环继承检测结果 `has_cycle` 与 `cycles`。

实现同时提供 MCP 工具和 CLI 子命令，不新增 native 依赖。

## 接口

### MCP

工具名：`get_type_hierarchy_by_class_name`

| 参数 | 类型 | 必填 | 默认 | 说明 |
|---|---|---|---|---|
| `repository_path` | string | 是 | — | 已完成 `yasamcp init` 的仓库本地路径（按 OSS26 接口约定命名） |
| `class_full_name` | string | 是 | — | 类或接口全限定名；支持 `com.example.Student`、`com.example::Student`、内部类 `com.example.Outer.Inner` |
| `direction` | string | 否 | `both` | `up`=仅祖先，`down`=仅后代，`both`=双向 |
| `max_depth` | int | 否 | `-1` | 最大遍历深度；`-1` 不限，`0` 只返回根节点信息 |
| `include_jdk_types` | bool | 否 | `false` | 向上链是否保留 `java.*` / `javax.*` / `jakarta.*` / `jdk.*` / `sun.*` / `com.sun.*` 类型 |

返回单个对象：

```json
{
  "root": "com.example.api.RequestValidator",
  "kind": "interface",
  "direction": "both",
  "ancestors": [
    {"full_name": "com.example.api.Validator", "kind": "interface", "depth": 1, "relation": "extends"}
  ],
  "descendants": [
    {
      "full_name": "com.example.impl.AbstractValidator",
      "kind": "abstract_class",
      "depth": 1,
      "relation": "implements",
      "is_abstract": true,
      "parent_in_chain": null
    }
  ],
  "total_ancestors": 1,
  "total_descendants": 1,
  "has_cycle": false,
  "cycles": []
}
```

字段说明：

- `kind`：`class` / `interface` / `abstract_class`，以及 CodeGraph 中的 `enum` / `struct` / `trait` / `protocol`；
- `relation`：`extends` 或 `implements`，表示当前条目与链上前驱之间的边类型；
- `parent_in_chain`：后代深度 >= 2 时，表示当前节点在本条遍历路径上的父节点；深度 1 为 `null`；
- `cycles`：检测到的循环路径列表（点分全限定名），例如 `["com.example.A", "com.example.B", "com.example.A"]`。

输入不合法（空名称、未知 `direction`、`max_depth < -1`、类不存在、短名歧义）会抛出参数错误，而不是静默返回空结果。

### CLI

```bash
yasamcp hierarchy com.example.api.RequestValidator -p /path/to/project
yasamcp hierarchy com.example.api.RequestValidator -p /path/to/project --direction down --max-depth 3 -j
yasamcp hierarchy com.example.impl.JsonValidator -p /path/to/project --include-jdk-types -j
```

CLI 的位置参数会自动交给 MCP 同名的 service 实现；`-j` 时输出完整 JSON。

## 实现方式

1. **根类型定位**：先用 `CodeGraphParamUtil.build_class_fqn_candidates()` 把 Java 点分全限定名转换为 CodeGraph 存储格式（包名保留 `.`，类型/内部类边界使用 `::`），在 `nodes` 中按 `qualified_name` 精确查询，限定 `kind` 为类型节点；只有裸短名输入未命中时才按 `name` 精确回退，并在多候选时报告歧义。
2. **邻接查询**：CodeGraph 的继承边方向为 `source=子类/实现类`、`target=父类/接口`，`kind` 为 `extends` 或 `implements`。每层只做一次批量 `IN` 查询（按 400 个 ID 分块，避免 SQLite 参数上限），查询同时返回邻接节点、关系和前驱 `origin_id`，用于按路径恢复遍历关系。
3. **未解析引用保守回收**：对 CodeGraph 记入 `unresolved_refs`（`status` 为 `failed` / `pending`）的 `extends` / `implements`，先剥离泛型参数和注解，再按以下优先级解析本地类型：
   - 全限定名 / 存储格式精确命中；
   - 源文件 `import` 命中（优先于同名类型）；
   - 同包直接类型；
   - 同包唯一嵌套类型；
   - 全仓库唯一短名。
   只有解析结果唯一、是类型节点且不是自引用时才补成层级边；外部 JDK/第三方类型、歧义名称保持忽略。元数据缺失 `unresolved_refs` 表时自动跳过，不影响基础查询。
4. **遍历与环检测**。广度优先遍历（BFS）按最短距离输出每个类型一次，保留已扫描的边，包括指向已发现类型的边。随后用非递归深度优先遍历（DFS）检查这些边。遇到当前路径中的节点时，只输出从该节点开始并回到它的闭合路径。这样能发现同层接口之间的环，也不会把普通菱形继承当成环。`max_depth` 边界上的类型不展开，未扫描的边不参与判定。`cycles` 给出发现循环的路径，不穷举全部简单环。
5. **抽象类判断**：优先读取 CodeGraph 的 `is_abstract` 字段；若 extractor 未填充该字段，回退读取当前 class 声明边界内的源码头部（不跨越上一个 `;` / `{` / `}`），去掉注释后检测 `abstract`。该回退只影响 `kind` / `is_abstract` 展示，不影响继承边本身。
6. **排序与输出**：祖先、后代分别按 `(depth, full_name)` 稳定排序；类型名统一输出为 Java 风格点分全限定名，内部类输出 `pkg.Outer.Inner`。

设已扫描的层级子图包含 `V` 个节点和 `E` 条边，输出的循环路径总长度为 `L`。除数据库查询、引用解析和排序外，图遍历及循环路径生成耗时 `O(V+E+L)`，辅助空间为 `O(V+E)`。环检测使用已扫描的边，无需再次查询数据库。

## 正确性覆盖

单元测试位于 `tests/unit/test_type_hierarchy_service.py`，覆盖以下场景。

- 多接口实现（一个类 `implements` 多个接口）；
- 接口继承接口（含父接口链）；
- `direction=up/down/both` 三种模式；
- `max_depth=0/1/正数/-1`；
- 超过 5 层的深层继承链；
- 抽象类（DB 标志 + 源码声明回退），以及“抽象外部类不会把非抽象内部类误判为抽象类”的边界；
- 内部类（`Outer.Inner`）及其命名输出；
- 菱形继承去重；
- 根节点环、同层接口之间的环、深度截断与 `cycles` 路径；
- JDK 类型过滤与 `include_jdk_types=true`；
- `unresolved_refs` 泛型父类回收（`NumberRange<Double>` → `NumberRange`）及后代反向查询；
- `unresolved_refs` import 解析优先于同包同名类型；
- 存储格式 FQN、点分 FQN、唯一短名、歧义短名、缺失类型与非法参数；
- MCP server wrapper 参数转发。

## 真实仓库验证

在 `apache/commons-lang`（master 分支）上用官方 native tools 执行 `yasamcp init` 生成索引：

- CodeGraph 规模：23,220 个节点、1,693 个类型节点、754 条 `extends` / `implements` 边，366 条未解析层级引用；
- 保守回收策略可解析其中 114 条本地引用（其余多为 `Serializable`、`RuntimeException`、`Supplier<T>` 等外部类型）；
- `org.apache.commons.lang3.DoubleRange`：祖先 `NumberRange` → `Range`，耗时约 0.098s；
- `org.apache.commons.lang3.AbstractLangTest`：334 个后代，耗时约 0.063s；
- `org.apache.commons.lang3.builder.StandardToStringStyle`：1 个祖先、22 个后代，耗时约 0.020s；
- `org.apache.commons.lang3.time.FastDatePrinter.Rule`：18 个后代，耗时约 0.019s；
- `org.apache.commons.lang3.builder.CompareToBuilder.Builder`：祖先解析为 `AbstractReflection.AbstractBuilder`（`abstract_class`）。

同时验证了 PyInstaller Linux 打包产物：打包后的 `yasamcp` 二进制能直接执行 `hierarchy` 命令并返回正确 JSON（SQL mapper 由 spec 的 glob 自动收集，service 由 `server.py` / `tools_service.py` 导入链收集）。

## 已知边界

- 基础结果仍依赖 CodeGraph 已抽取的 `extends` / `implements` 边；本工具只对 `unresolved_refs` 中能证明唯一的本地类型做保守回收，不会猜测外部类型或歧义名称。若某种语言/语法完全没有被 extractor 记录，也无法在查询层恢复。
- `include_jdk_types=true` 只能列出 CodeGraph 中实际存在的 JDK 节点；当前索引通常只保存项目内类型，因此 JDK 节点可能本来就不在库中。
- 抽象类源码回退是当前 class 声明头部（不跨越上一个 `;` / `{` / `}` 边界）内的保守文本检查；若 class 声明跨超过约 10 行或使用非常规修饰符顺序，可能仍显示为 `class`，但不会改变继承/实现关系，也不会把外部类的 `abstract` 误算到内部类。
