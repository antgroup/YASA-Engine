-- Type hierarchy queries for get_type_hierarchy_by_class_name.
--
-- CodeGraph stores package segments with dots and type/member boundaries with
-- "::", e.g. "com.example.api::RequestValidator".  Inheritance edges point
-- from the child to its parent:
--   class Child extends Parent       -> source=Child,   target=Parent,   kind='extends'
--   interface Sub extends Base       -> source=Sub,     target=Base,     kind='extends'
--   class Impl implements Interface  -> source=Impl,    target=Interface, kind='implements'

-- name: type_hierarchy_root_by_fqns
SELECT id, kind, name, qualified_name, file_path, start_line, end_line,
       is_abstract, language
FROM nodes
WHERE qualified_name IN ({placeholders})
  AND kind IN ('class', 'interface', 'enum', 'struct', 'trait', 'protocol')
ORDER BY qualified_name, file_path, start_line, id

-- name: type_hierarchy_root_by_name
SELECT id, kind, name, qualified_name, file_path, start_line, end_line,
       is_abstract, language
FROM nodes
WHERE name = ?
  AND kind IN ('class', 'interface', 'enum', 'struct', 'trait', 'protocol')
ORDER BY qualified_name, file_path, start_line, id

-- name: type_hierarchy_parents
SELECT p.id, p.kind, p.name, p.qualified_name, p.file_path, p.start_line, p.end_line,
       p.is_abstract, p.language,
       e.kind AS relation,
       e.source AS origin_id
FROM edges e
JOIN nodes p ON p.id = e.target
WHERE e.source IN ({placeholders})
  AND e.kind IN ('extends', 'implements')
  AND p.kind IN ('class', 'interface', 'enum', 'struct', 'trait', 'protocol')
ORDER BY p.qualified_name, p.id, e.kind, e.source

-- name: type_hierarchy_children
SELECT c.id, c.kind, c.name, c.qualified_name, c.file_path, c.start_line, c.end_line,
       c.is_abstract, c.language,
       e.kind AS relation,
       e.target AS origin_id
FROM edges e
JOIN nodes c ON c.id = e.source
WHERE e.target IN ({placeholders})
  AND e.kind IN ('extends', 'implements')
  AND c.kind IN ('class', 'interface', 'enum', 'struct', 'trait', 'protocol')
ORDER BY c.qualified_name, c.id, e.kind, e.target

-- name: type_hierarchy_unresolved_refs
SELECT u.id, u.from_node_id AS source_id, u.reference_name, u.reference_kind,
       u.file_path AS reference_file_path, u.line AS reference_line,
       n.kind AS source_kind, n.name AS source_name,
       n.qualified_name AS source_qualified_name,
       n.file_path AS source_file_path, n.start_line AS source_start_line,
       n.end_line AS source_end_line, n.is_abstract AS source_is_abstract,
       n.language AS source_language
FROM unresolved_refs u
JOIN nodes n ON n.id = u.from_node_id
WHERE u.from_node_id IN ({placeholders})
  AND u.reference_kind IN ('extends', 'implements')
  AND u.status IN ('failed', 'pending')
  AND u.reference_name IS NOT NULL
  AND trim(u.reference_name) != ''
ORDER BY u.from_node_id, u.line, u.id

-- name: type_hierarchy_all_unresolved_refs
SELECT u.id, u.from_node_id AS source_id, u.reference_name, u.reference_kind,
       u.file_path AS reference_file_path, u.line AS reference_line,
       n.kind AS source_kind, n.name AS source_name,
       n.qualified_name AS source_qualified_name,
       n.file_path AS source_file_path, n.start_line AS source_start_line,
       n.end_line AS source_end_line, n.is_abstract AS source_is_abstract,
       n.language AS source_language
FROM unresolved_refs u
JOIN nodes n ON n.id = u.from_node_id
WHERE u.reference_kind IN ('extends', 'implements')
  AND u.status IN ('failed', 'pending')
  AND u.reference_name IS NOT NULL
  AND trim(u.reference_name) != ''
ORDER BY u.from_node_id, u.line, u.id

-- name: type_hierarchy_imports_by_file
SELECT DISTINCT file_path, name
FROM nodes
WHERE kind = 'import'
  AND file_path IN ({placeholders})
ORDER BY file_path, name
