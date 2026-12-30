package main

import (
	"net/http"
	"os/exec"

	goji "goji.io"
	"goji.io/pat"
	goji1 "github.com/zenazn/goji"
	"github.com/zenazn/goji/web"
)

func v2ParamHandler(w http.ResponseWriter, r *http.Request) {
	cmd := pat.Param(r, "cmd")
	exec.Command("sh", "-c", cmd).Run()
	w.Write([]byte("ok"))
}

func v2QueryHandler(w http.ResponseWriter, r *http.Request) {
	value := r.URL.Query().Get("value")
	exec.Command("sh", "-c", value).Run()
	w.Write([]byte("ok"))
}

func v1ParamHandler(c web.C, w http.ResponseWriter, r *http.Request) {
	cmd := c.URLParams["cmd"]
	exec.Command("sh", "-c", cmd).Run()
	w.Write([]byte("ok"))
}

func v1QueryHandler(w http.ResponseWriter, r *http.Request) {
	value := r.URL.Query().Get("value")
	exec.Command("sh", "-c", value).Run()
	w.Write([]byte("ok"))
}

func safeHandler(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("safe"))
}

func main() {
	mux := goji.NewMux()
	mux.HandleFunc(pat.Get("/run/:cmd"), v2ParamHandler)
	mux.Handle(pat.Post("/query"), http.HandlerFunc(v2QueryHandler))
	mux.HandleFunc(pat.Get("/safe"), safeHandler)

	goji1.Get("/v1/:cmd", v1ParamHandler)
	goji1.Post("/v1/query", v1QueryHandler)
	admin := web.New()
	admin.Get("/admin/:cmd", v1ParamHandler)
	goji1.Handle("/admin/*", admin)
}
