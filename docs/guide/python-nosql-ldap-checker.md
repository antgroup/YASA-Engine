# Python NoSQL 与 LDAP 注入检查器（CWE-943 / CWE-90）

## 1. 背景与目标

Python 默认规则配置尚未覆盖 PyMongo / Motor NoSQL 注入与 `ldap3` / `python-ldap` LDAP 注入；若直接按方法短名（如 `find`、`search`、`update_one`）配置通配规则，会对字符串 `str.find()`、正则 `re.search()` 及无关对象的 `.find()` 产生大量误报。

## 2. 覆盖范围

- **NoSQL 注入（CWE-943，PyMongo / Motor）**：
  - 跟踪 `MongoClient` / `AsyncIOMotorClient` -> `client[db]` / `get_database` -> `db[coll]` / `get_collection` 对象链，覆盖 `find`、`find_one`、`find_one_and_update`、`find_one_and_delete`、`delete_one`/`delete_many`、`update_one`/`update_many`、`replace_one`、`count_documents`、`aggregate`；
  - 仅检查 `filter`/`pipeline` 参数位，忽略 `projection` 等辅助参数；识别受控查询字典及 `$where`/`$regex` 操作符注入，允许安全标量强转（`ObjectId`、`int`、`float`、`bool`、`UUID`）等值过滤。
- **LDAP 注入（CWE-90，`ldap3` / `python-ldap`）**：
  - 跟踪 `ldap3.Connection` 与 `ldap.initialize` / `ldap.open` 连接对象，覆盖 `search`、`search_s`、`search_ext`、`search_ext_s`、`simple_bind_s`、`bind_s`；
  - 仅检查 DN 与搜索过滤表达式参数位，识别 `escape_filter_chars`、`escape_rdn`、`escape_dn_chars` 等标准净化函数。
- **误报控制**：受文件级导入表与接收者对象类型双门控，不干扰 `str.find()`、`re.search()` 等同名方法。

## 3. 使用与测试

```bash
yasa --language python --checkerPackIds taint-flow-python-nosql-ldap --report ./report /path/to/app
npm run test-python-nosql-ldap
```
