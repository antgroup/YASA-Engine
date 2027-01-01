const express = require('express')
const got = require('got')
const ky = require('ky')

const app = express()

function gotCall(req, res) {
  return got(req.query.url)
}

function gotGet(req, res) {
  return got.get(req.query.url)
}

function gotPost(req, res) {
  return got.post(req.query.url)
}

function gotPut(req, res) {
  return got.put(req.query.url)
}

function gotPatch(req, res) {
  return got.patch(req.query.url)
}

function gotDelete(req, res) {
  return got.delete(req.query.url)
}

function gotHead(req, res) {
  return got.head(req.query.url)
}

function kyCall(req, res) {
  return ky(req.query.url)
}

function kyGet(req, res) {
  return ky.get(req.query.url)
}

function kyPost(req, res) {
  return ky.post(req.query.url)
}

function kyPut(req, res) {
  return ky.put(req.query.url)
}

function kyPatch(req, res) {
  return ky.patch(req.query.url)
}

function kyDelete(req, res) {
  return ky.delete(req.query.url)
}

function kyHead(req, res) {
  return ky.head(req.query.url)
}

function safeTarget(req, res) {
  return got.get('https://example.com/health') // SAFE_TARGET
}

app.get('/got', gotCall)
app.get('/got-get', gotGet)
app.get('/got-post', gotPost)
app.get('/got-put', gotPut)
app.get('/got-patch', gotPatch)
app.get('/got-delete', gotDelete)
app.get('/got-head', gotHead)
app.get('/ky', kyCall)
app.get('/ky-get', kyGet)
app.get('/ky-post', kyPost)
app.get('/ky-put', kyPut)
app.get('/ky-patch', kyPatch)
app.get('/ky-delete', kyDelete)
app.get('/ky-head', kyHead)
app.get('/safe', safeTarget)

module.exports = app
