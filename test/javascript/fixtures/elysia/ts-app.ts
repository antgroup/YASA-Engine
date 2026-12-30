import { Elysia } from 'elysia'
import { exec } from 'child_process'

interface CmdQuery {
  cmd: string
}

const app = new Elysia({ prefix: '/ts' })
  .post('/exec', ({ query, body }: { query: CmdQuery; body: { arg: string } }) => {
    exec(query.cmd)
    exec(body.arg)
  })
  .group('/v1', (g: Elysia) =>
    g.post('/ctx', (ctx: { headers: Record<string, string> }) => {
      eval(ctx.headers['x-eval'])
    })
  )
  .use((sub: Elysia) =>
    sub.delete('/item/:id', ({ params }: { params: { id: string } }) => {
      exec(params.id)
    })
  )

export default app
