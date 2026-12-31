import { exec } from 'child_process'
import router from 'some-other-router'

router.get('/other', (ctx) => {
  const cmd = String(ctx.request.input('cmd') || '')
  exec(cmd)
})
