const ejs = require('ejs')
const pug = require('pug')

function safeRender(req) {
  return ejs.render('Hello <%= name %>', { name: req.query.name })
}

function vulnerableRender(req) {
  return ejs.render(req.query.tpl)
}

function safePugRender(req) {
  return pug.renderFile('views/index.pug', { name: req.query.name })
}

module.exports = { safeRender, vulnerableRender, safePugRender }
