# Python 校验感知的开放重定向与 HTTP 响应头/CRLF 注入检查器（CWE-601 / CWE-113）

## 概述

`taint_flow_python_redirect_header`（规则包 `taint-flow-python-redirect-header`）用于检测 Python Web 应用中的两类高发响应安全缺陷：

1. **开放重定向（CWE-601）**：覆盖 Flask `redirect`、FastAPI/Starlette `RedirectResponse`、Django `redirect` / `HttpResponseRedirect` / `HttpResponsePermanentRedirect` 以及 Tornado `self.redirect`。
2. **HTTP 响应头与 Cookie CRLF 注入（CWE-113 / CWE-93）**：覆盖 `Response(..., headers=...)`、`make_response()` 实例上的 `set_header` / `add_header` / `set_cookie`、`headers.add` / `headers.set` 及 Tornado `self.set_header`。

## 上下文感知与误报控制

- **识别真实重定向防护并拦截绕过模式**：
  - 放行固定站内相对路径（非 `//`）、`url_for`/`reverse`、固定相对前缀 + `quote()`/`int()`，以及位于调用前的 `url_has_allowed_host_and_scheme`、`is_safe_url`、`urlparse`（同时校验 `netloc` 与 `scheme`/域名白名单）防护；
  - 对仅做 `startswith("/")` 却未校验协议相对地址 `//evil.com` 的常见弱防护**保持告警**。
- **精确区分响应头与响应体及 CRLF 净化**：
  - 对 `Response(content=..., headers=...)` 仅检查 `headers` 参数，不因响应体污点产生误报；
  - 放行经 `.replace("\r", ...)` / `.replace("\n", ...)`、`re.sub` 剥离控制字符、URL 编码或前置 `if "\r" in val` 校验的值。

## 使用与测试

```bash
# 运行专项扫描
npx tsx src/main.ts \
  --sourcePath /path/to/python/project \
  --language python \
  --checkerPackIds taint-flow-python-redirect-header \
  --report ./report_redirect_header

# 运行端到端正负例回归测试
npm run test-python-redirect-header
```
