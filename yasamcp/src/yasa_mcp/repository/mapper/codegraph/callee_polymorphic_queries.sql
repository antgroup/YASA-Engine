-- 下游调用（find_callees_by_method_name）使用的只读 CodeGraph 模板。
-- 仅使用固定列投影与参数绑定，不接受动态条件拼接；支持 interface/class 继承链与方法定位。

-- name: callee_type_nodes_by_fqn
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('class', 'interface', 'struct', 'trait', 'protocol', 'enum')
  AND qualified_name = ?
ORDER BY qualified_name, start_line, id

-- name: callee_type_nodes_by_short_name
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('class', 'interface', 'struct', 'trait', 'protocol', 'enum')
  AND name = ?
ORDER BY qualified_name, start_line, id

-- name: callee_direct_subtypes_by_target_id
-- CodeGraph 的 implements/extends 边方向固定为：source=子类型/实现类，target=父类型/接口。
SELECT
    c.id,
    c.kind,
    c.name,
    c.qualified_name,
    c.signature,
    c.return_type,
    c.file_path,
    c.start_line,
    c.start_column,
    c.end_line,
    c.end_column,
    e.kind AS edge_kind
FROM edges e
JOIN nodes c
  ON c.id = e.source
 AND c.kind IN ('class', 'interface', 'struct', 'trait', 'protocol', 'enum')
WHERE e.target = ?
  AND e.kind IN ('implements', 'extends')
ORDER BY c.qualified_name, c.start_line, c.id

-- name: callee_methods_by_owner_and_name
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('method', 'function', 'constructor')
  AND qualified_name = ? || '::' || ?
ORDER BY start_line, start_column, id

-- name: callee_method_nodes_by_fqn
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('method', 'function', 'constructor')
  AND qualified_name = ?
ORDER BY file_path, start_line, start_column, id

-- name: callee_method_nodes_by_suffix
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('method', 'function', 'constructor')
  AND REGEXP(?, qualified_name)
ORDER BY qualified_name, file_path, start_line, start_column, id
