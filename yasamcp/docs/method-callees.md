# find_callees_by_method_name（方法下游调用查询）

`find_callees_by_method_name` 对应 Issue #140：给定一个方法的全限定名，正向返回该方法体内被实际触发调用的所有下游方法（callee），并支持对接口/抽象类调用按继承索引展开为全部具体实现方法。

## MCP 工具

工具名：`find_callees_by_method_name`

### 输入参数

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | :---: | :---: | --- |
| `repository_path` | `string` | 是 | — | 仓库本地绝对路径 |
| `method_full_name` | `string` | 是 | — | 调用方法的全限定名（支持 `.` 或 `::` 分隔） |
| `parameter_types` | `string[]` | 否 | `null` | 形参类型列表，用于重载方法消歧（支持简名与 FQN，传 `[]` 匹配无参重载） |
| `resolve_polymorphic` | `bool` | 否 | `true` | 为 `true` 时将接口/抽象类调用展开为所有具体实现方法 |
| `include_jdk_calls` | `bool` | 否 | `false` | 是否保留 `java.*` / `javax.*` 等 JDK 标准库调用 |
| `max_depth` | `int` | 否 | `1` | 最大正向展开深度（默认 `1`，仅直接被调方法） |

### 输出示例

```json
{
  "source_method": "com.example.service.UserService.getUserOrThrow",
  "total_callees": 2,
  "callees": [
    {
      "callee_method_full_name": "com.example.dao.UserDao.findById",
      "callee_signature": "findById(java.lang.Long): java.util.Optional<User>",
      "call_site_line": 31,
      "call_site_snippet": "userDao.findById(id)",
      "is_polymorphic_resolved": false,
      "resolved_implementations": null,
      "is_jdk_call": false,
      "depth": 1
    },
    {
      "callee_method_full_name": "com.example.validator.RequestValidator.validate",
      "callee_signature": "validate(String): void",
      "call_site_line": 37,
      "call_site_snippet": "validator::validate",
      "is_polymorphic_resolved": true,
      "resolved_implementations": [
        "com.example.validator.JsonRequestValidator.validate",
        "com.example.validator.XmlRequestValidator.validate"
      ],
      "is_jdk_call": false,
      "depth": 1
    }
  ]
}
```

## CLI 用法

```bash
# 查询单个方法的直接下游调用（默认开启多态展开、排除 JDK）
yasamcp method-callees com.example.service.UserService.getUserOrThrow -p /path/to/project -j

# 指定形参类型消歧重载，并包含 JDK 调用
yasamcp method-callees com.example.service.UserService.find \
  --param-type java.lang.Long \
  --include-jdk-calls \
  -p /path/to/project -j

# 关闭多态展开并展开 2 层调用
yasamcp method-callees com.example.service.UserService.getUserOrThrow \
  --no-resolve-polymorphic --max-depth 2 \
  -p /path/to/project -j
```

## 语义与边界

- **调用形态覆盖**：实例调用、静态调用、构造器调用（`new` / `this(...)` / `super(...)`）、方法引用（`::`）与链式调用（含基于声明文件上下文的返回类型推导）。
- **Lambda / 方法引用过滤**：跳过仅赋值未执行或延迟返回（`return () -> ...`）的 lambda 与方法引用；保留作为调用实参传入、立即执行（IIFE）或在同一作用域被触发执行的路径。
- **多态展开**：通过 CodeGraph `implements`/`extends` 边（以及无缓存时的源码 AST 继承索引）向下 BFS 遍历，具备循环继承保护。
- **未解析反射调用**：`Class.forName` / `Class.getMethod` / `Method.invoke` 等标准库反射按 JDK 调用分类；未知 receiver 的动态反射调用保留原始调用信息，不崩溃也不捏造静态目标。
