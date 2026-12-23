# trace_call_chain_upstream_by_method_name（方法上游调用链追踪）

`trace_call_chain_upstream_by_method_name` 对应 Issue #141：从一个目标方法（sink）出发，反向追溯所有可能到达它的多跳、多分支上游调用链，直到命中入口方法（如 Spring Controller / JAX-RS / RPC / Public API）或达到深度/数量上限，输出每条链路的入口标识、方法路径、调用行号与截断原因。

## MCP 工具

工具名：`trace_call_chain_upstream_by_method_name`

### 输入参数

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | :---: | :---: | --- |
| `repository_path` | `string` | 是 | — | 仓库本地绝对路径 |
| `method_full_name` | `string` | 是 | — | 目标方法（sink）全限定名（支持 `.` 或 `::` 分隔） |
| `parameter_types` | `string[]` | 否 | `null` | 形参类型列表，用于重载方法消歧 |
| `max_depth` | `int` | 否 | `5` | 链深度限制（范围 `1..10`） |
| `max_chains` | `int` | 否 | `50` | 返回的不同调用链上限 |
| `stop_at_entry_kind` | `enum` | 否 | `"controller"` | 停止追溯的入口类型：`any` / `controller` / `public_api` / `none` |
| `include_test_code` | `bool` | 否 | `false` | 是否包含测试代码中的上游调用 |

### 输出示例

```json
{
  "target_method": "com.example.dao.UserDao.executeRawSql",
  "total_chains": 1,
  "max_depth_reached": 4,
  "chains": [
    {
      "chain_id": 1,
      "depth": 4,
      "entry_point": {
        "method_full_name": "com.example.controller.SearchController.search",
        "entry_kind": "controller",
        "http_route": "GET /search"
      },
      "path": [
        {"method_full_name": "com.example.controller.SearchController.search", "line": 14, "calls_next_at_line": 15, "file_path": "src/com/example/controller/SearchController.java"},
        {"method_full_name": "com.example.service.SearchService.run", "line": 12, "calls_next_at_line": 13, "file_path": "src/com/example/service/SearchService.java"},
        {"method_full_name": "com.example.dao.UserDao.search", "line": 10, "calls_next_at_line": 11, "file_path": "src/com/example/dao/UserDao.java"},
        {"method_full_name": "com.example.dao.UserDao.executeRawSql", "line": 14, "calls_next_at_line": null, "file_path": "src/com/example/dao/UserDao.java"}
      ],
      "truncated_reason": null
    }
  ],
  "truncated": false,
  "truncated_reason": null
}
```

## CLI 用法

```bash
# 从 sink 方法向上追溯到 Spring Controller 入口
yasamcp upstream-chain com.example.dao.UserDao.executeRawSql -p /path/to/project -j

# 调整深度与停止条件，并包含测试代码
yasamcp upstream-chain com.example.dao.UserDao.executeRawSql \
  --max-depth 8 --max-chains 20 --stop-at-entry-kind none --include-test-code \
  -p /path/to/project -j
```

## 语义与边界

- **多分支独立保留**：按单条路径分别记录已访问节点，菱形汇聚或共享中间服务方法不会丢失分支。
- **多态向上溯源**：结合 CodeGraph `implements` / `extends` 边（以及无缓存时的源码 AST 继承信息），将针对接口/父类方法的调用自动归入实现类的上游调用链。
- **入口识别**：支持 Spring `@Controller`/`@RestController`/`@RequestMapping`/`@GetMapping`/`@PostMapping` 等（自动拼接类级+方法级路由）、JAX-RS `@Path`/`@GET`、Servlet `HttpServlet`、Dubbo/gRPC/MQ/Scheduled/`main` 及 Python FastAPI/Flask 路由。
- **循环与截断**：检测到调用环路时立即剪枝并在该链与顶层结果标记 `truncated_reason: "cycle"`；触及深度上限标记 `"max_depth"`，触及链数上限标记 `"max_chains"`。
