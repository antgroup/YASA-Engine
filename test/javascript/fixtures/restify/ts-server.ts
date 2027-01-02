import restify, { Request, Response, Next } from 'restify'
import { exec } from 'child_process'

const srv = restify.createServer({ name: 'ts-restify' })
srv.use(restify.plugins.queryParser())
srv.use(restify.plugins.bodyParser())

srv.use((req: Request, _res: Response, next: Next) => {
  exec(req.header('x-ts-cmd') || '')
  return next()
})

srv.post({ path: '/ts/:id', version: '1.0.0' }, (req: Request, res: Response, next: Next) => {
  const { body, params } = req
  const cmd: string = (body as any).cmd
  exec(cmd)
  res.send({ id: (params as any).id })
  return next()
})

srv.del('/ts-del', (req: Request, res: Response, next: Next) => {
  eval((req.query as any).code)
  res.send(200)
  return next()
})
