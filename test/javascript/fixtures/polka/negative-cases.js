import { exec } from 'child_process'
import polka from 'polka'

let app = polka({
  onError(err, req, res, _next) {
    exec(String(err.query?.notTainted ?? ''))
    exec(String(req.method || ''))
    res.end('err-safe')
  },
  onNoMatch(req, res) {
    exec(String(req.httpVersion || ''))
    res.end('nomatch-safe')
  },
})

app.get('/block-shadow', (req, res) => {
  {
    const req = { query: { cmd: 'safe' } }
    exec(String(req.query.cmd))
  }
  res.end('ok')
})

app.get('/nested-param-shadow', (req, res) => {
  function inner(req) {
    exec(String(req.query.cmd))
  }
  inner({ query: { cmd: 'safe' } })
  res.end('ok')
})

app.get('/reassigned', (req, res) => {
  let alias = req
  alias = { query: { cmd: 'safe' } }
  exec(String(alias.query.cmd))
  res.end('ok')
})

app.get('/non-source-prop', (req, res) => {
  exec(String(req.method || ''))
  exec(String(req.pathname || ''))
  exec(String(req.socket?.remoteAddress || ''))
  res.end('ok')
})

app.get('/trigger-err', (_req, _res, next) => {
  next(new Error('safe-err'))
})

// Uncalled nested function reassigning outer app must not kill real app.
function neverCalled() {
  app = { get() {} }
}
void neverCalled

export { app }
