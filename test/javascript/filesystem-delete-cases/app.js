const express = require('express')
const fs = require('fs')

const app = express()

function rmCallback(req, res) {
  return fs.rm(req.body.target)
}

function rmSyncCall(req, res) {
  return fs.rmSync(req.body.target)
}

function rmdirCallback(req, res) {
  return fs.rmdir(req.body.target)
}

function rmdirSyncCall(req, res) {
  return fs.rmdirSync(req.body.target)
}

function unlinkCallback(req, res) {
  return fs.unlink(req.body.target)
}

function unlinkSyncCall(req, res) {
  return fs.unlinkSync(req.body.target)
}

function promisesRm(req, res) {
  return fs.promises.rm(req.body.target)
}

function promisesRmdir(req, res) {
  return fs.promises.rmdir(req.body.target)
}

function promisesUnlink(req, res) {
  return fs.promises.unlink(req.body.target)
}

function rimrafCall(req, res) {
  return fs.rimraf(req.body.target)
}

function safeTarget(req, res) {
  return fs.rmSync('/tmp/yasa-safe-target') // SAFE_TARGET
}

app.post('/rm', rmCallback)
app.post('/rm-sync', rmSyncCall)
app.post('/rmdir', rmdirCallback)
app.post('/rmdir-sync', rmdirSyncCall)
app.post('/unlink', unlinkCallback)
app.post('/unlink-sync', unlinkSyncCall)
app.post('/promises-rm', promisesRm)
app.post('/promises-rmdir', promisesRmdir)
app.post('/promises-unlink', promisesUnlink)
app.post('/rimraf', rimrafCall)
app.post('/safe', safeTarget)

module.exports = app
