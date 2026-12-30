# Python URL 参数与主机校验感知 SSRF 检查器（CWE-918）

## 1. 背景与目标

Python 通用规则将 `requests.get` / `requests.post` 配置为 `args: ["*"]`，导致向固定可信域名发送用户输入参数（如 `requests.get("https://api.example.com/search", params={"q": user_q})`）时产生误报；同时缺少对 `requests.Session`、`httpx.Client` / `AsyncClient`、`aiohttp.ClientSession`、`urllib3.PoolManager`、`http.client.HTTPConnection` 的 URL/Host 参数位区分与主机校验识别。

## 2. 覆盖范围

- **HTTP 客户端库**：`requests`（模块级与 `Session`）、`httpx`（模块级与 `Client` / `AsyncClient`）、`aiohttp.ClientSession`、`urllib.request`（`urlopen` / `Request` / `urlretrieve`）、`urllib3.PoolManager`、`http.client.HTTPConnection` / `HTTPSConnection`。
- **参数位区分与误报控制**：
  - `get`/`post`/`put`/`delete`/`patch`/`head`/`options`/`urlopen` 仅检查位置 0 或 `url=`；`request(method, url, ...)` 仅检查位置 1 或 `url=`；`HTTPConnection(host)` 仅检查位置 0 或 `host=`；严格跳过 `params`/`headers`/`json`/`data`。
  - 识别固定可信源前缀 + `quote`/`quote_plus`/`int`/`float`/`UUID` 安全路径段。
  - 识别同函数内位于调用之前的前置 `urlparse`/`urlsplit` + 主机白名单或 `ipaddress.is_private`/`is_loopback` 校验防护。

## 3. 使用与测试

```bash
yasa --language python --checkerPackIds taint-flow-python-ssrf --report ./report /path/to/app
npm run test-python-ssrf
```
