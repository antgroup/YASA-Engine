import { exec } from 'child_process'
import polka, { Request, Polka } from 'polka'

function bodyParser(req: Request, _res: any, next: any): void {
  let raw = ''
  if (typeof (req as any).on === 'function') {
    ;(req as any).on('data', (chunk: any) => {
      raw += chunk
    })
    ;(req as any).on('end', () => {
      try {
        ;(req as any).body = raw ? JSON.parse(raw) : {}
      } catch (_err) {
        ;(req as any).body = {}
      }
      next()
    })
    return
  }
  ;(req as any).body = {}
  next()
}

function typedHandler(req: Request, res: any): void {
  exec(String(req.query.cmd || ''))
  res.end('ok')
}

function typedErrorHandler(err: Error, req: Request, res: any, _next: any): void {
  exec(String(req.path || ''))
  res.statusCode = 500
  res.end(err.message)
}

const subApp: Polka = polka().post('/sub-action', (req: Request, res: any) => {
  exec(String((req as any).body.payload || ''))
  res.end('sub')
})

const app: Polka = polka({
  onError: typedErrorHandler,
  onNoMatch(req: Request, res: any): void {
    exec(String(req.originalUrl || ''))
    res.statusCode = 404
    res.end('miss')
  },
})

app.use(bodyParser)
app.use('/sub', subApp)
app.get('/boom', (_req: Request, _res: any, next: any) => {
  next(new Error('boom'))
})
app.all('/all', (req: Request, res: any) => {
  exec(String(req.headers['x-cmd'] || ''))
  res.end('all')
})
app.add('PUT', '/item/:id', typedHandler)

export { app }
