import { exec } from 'child_process'
import Route from '@ioc:Adonis/Core/Route'

Route.get('/v5/search', async (ctx) => {
  const q = ctx.request.qs()
  const cmd = String(q.term || '')
  exec(cmd)
})

Route.post('/v5/exec', async ({ request }) => {
  const all = request.all()
  const cmd = String(all.cmd || '')
  exec(cmd)
})

Route.group(() => {
  Route.get('/v5/ip', (ctx) => {
    const clientIp = String(ctx.request.ip() || '')
    eval(clientIp)
  })
}).prefix('/legacy')
