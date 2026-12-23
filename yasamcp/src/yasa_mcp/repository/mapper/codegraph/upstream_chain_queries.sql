-- 上游调用链追踪（trace_call_chain_upstream_by_method_name）使用的只读 CodeGraph 模板。
-- 仅使用固定列投影与参数绑定，不接受动态条件拼接；支持方法定位与父接口/父类向上回溯。

-- name: upstream_method_nodes_by_fqn
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('method', 'function', 'constructor')
  AND qualified_name = ?
ORDER BY file_path, start_line, start_column, id

-- name: upstream_method_nodes_by_suffix
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('method', 'function', 'constructor')
  AND REGEXP(?, qualified_name)
ORDER BY qualified_name, file_path, start_line, start_column, id

-- name: upstream_type_nodes_by_fqn
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('class', 'interface', 'struct', 'trait', 'protocol', 'enum')
  AND qualified_name = ?
ORDER BY qualified_name, start_line, id

-- name: upstream_direct_supertypes_by_source_id
-- CodeGraph 的 implements/extends 边方向固定为：source=子类型/实现类，target=父类型/接口。
SELECT
    p.id,
    p.kind,
    p.name,
    p.qualified_name,
    p.signature,
    p.return_type,
    p.file_path,
    p.start_line,
    p.start_column,
    p.end_line,
    p.end_column,
    e.kind AS edge_kind
FROM edges e
JOIN nodes p
  ON p.id = e.target
 AND p.kind IN ('class', 'interface', 'struct', 'trait', 'protocol', 'enum')
WHERE e.source = ?
  AND e.kind IN ('implements', 'extends')
ORDER BY p.qualified_name, p.start_line, p.id

-- name: upstream_methods_by_owner_and_name
SELECT id, kind, name, qualified_name, signature, return_type, file_path, start_line, start_column, end_line, end_column
FROM nodes
WHERE kind IN ('method', 'function', 'constructor')
  AND qualified_name = ? || '::' || ?
ORDER BY start_line, start_column, id
