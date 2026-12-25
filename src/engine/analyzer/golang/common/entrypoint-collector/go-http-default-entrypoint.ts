export {}

// net/http 形态默认 source 清单：覆盖 *http.Request / *url.URL / url.Values 三类典型 Web 入口
// 复盘根因：tasks/review/amazonsftp-change-sql/REVIEW_REPORT.md §5.2 修复 A
// 与 gin-default-entrypoint 互不重叠（calleeType 不同，不会双注入）

const HttpRequestType = '*http.Request'
const HttpHeaderType = 'http.Header'
const UrlValuesType = 'url.Values'

// 字段访问 source：仅标记不可信边界 *http.Request 的外部可控字段
// 不要把 *url.URL 字段或 .Query() 无条件标为 source，否则常量 url.Parse("https://example.com?a=1") 会误报；
// 来自 r.URL 的字段和 .Query() 会通过 *http.Request.URL 污点传播自动携带污点。
const defaultHttpRequestFieldTaintSource = [
  'URL',
  'Header',
  'Body',
  'Form',
  'PostForm',
  'MultipartForm',
  'Host',
  'RequestURI',
  'RemoteAddr',
]

// 返回值 source：方法调用结果作为 taint
const defaultHttpRequestFuncCallReturnValueTaintSource = [
  'FormValue',
  'PostFormValue',
  'Cookie',
  'Cookies',
  'Referer',
  'UserAgent',
  'PathValue',
]
const defaultHttpHeaderFuncCallReturnValueTaintSource = ['Get', 'Values']
const defaultUrlValuesFuncCallReturnValueTaintSource = ['Get']

/**
 * 获取 net/http default source（仅 source，无 entrypoint 自采集）
 * @returns 三类 taint source 数组
 */
function getGoHttpEntryPointAndSource(): {
  TaintSource: any[]
  FuncCallArgTaintSource: any[]
  FuncCallReturnValueTaintSource: any[]
} {
  const TaintSource: any[] = []
  const FuncCallArgTaintSource: any[] = []
  const FuncCallReturnValueTaintSource: any[] = []

  const addFieldSources = (className: string, fields: string[]) => {
    for (const fieldName of fields) {
      TaintSource.push({
        className,
        introPoint: 4,
        kind: 'GO_INPUT',
        path: fieldName,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }
  }

  const addReturnSources = (calleeType: string, funcs: string[]) => {
    for (const funcName of funcs) {
      FuncCallReturnValueTaintSource.push({
        values: [0],
        calleeType,
        introPoint: 4,
        kind: 'GO_INPUT',
        fsig: funcName,
        scopeFile: 'all',
        scopeFunc: 'all',
      })
    }
  }

  addFieldSources(HttpRequestType, defaultHttpRequestFieldTaintSource)

  addReturnSources(HttpRequestType, defaultHttpRequestFuncCallReturnValueTaintSource)
  addReturnSources(HttpHeaderType, defaultHttpHeaderFuncCallReturnValueTaintSource)
  addReturnSources(UrlValuesType, defaultUrlValuesFuncCallReturnValueTaintSource)

  return {
    TaintSource,
    FuncCallArgTaintSource,
    FuncCallReturnValueTaintSource,
  }
}

module.exports = {
  getGoHttpEntryPointAndSource,
}
