import { Elysia } from 'elysia'
import { exec } from 'child_process'

const app = new Elysia()
  .get('/safe', (ctx) => {
    ctx.set.status = 200
    exec(ctx.set.headers['x-server'])
    exec(ctx.store.config)
    exec(ctx.redirect('/home'))
    exec(ctx.status)
    exec('echo constant')
    return ctx.store
  })
  .get('/safe-destruct', ({ set, store }) => {
    exec(set.headers['x-server'])
    exec(store.secret)
  })

function unusedPlugin(sub) {
  return sub.get('/never-used', (ctx) => {
    exec(ctx.query.cmd)
  })
}

const map = new Map()
map.get('k', ({ query }) => {
  exec(query.cmd)
})

export { app, unusedPlugin }
