function redirect(req, res) {
  return res.redirect(req.query.next)
}

function safeRedirect(req, res) {
  return res.redirect('/home')
}

function locationHeader(req, res) {
  res.location(req.query.target)
  return res.sendStatus(302)
}

function koaRedirect(ctx) {
  return ctx.redirect(ctx.query.next)
}

module.exports = {
  redirect,
  safeRedirect,
  locationHeader,
  koaRedirect,
}
