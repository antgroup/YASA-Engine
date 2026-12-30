package main

import (
	"context"
	"net/http"
	"os/exec"

	"github.com/go-chi/chi/v5"
)

func cmdHandler(w http.ResponseWriter, r *http.Request) {
	cmd := chi.URLParam(r, "cmd")
	exec.Command("sh", "-c", cmd).Run()
	w.Write([]byte("ok"))
}

func ctxHandler(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParamFromCtx(r.Context(), "name")
	exec.Command("sh", "-c", name).Run()
	w.Write([]byte("ok"))
}

func mountHandler(w http.ResponseWriter, r *http.Request) {
	target := chi.URLParam(r, "target")
	exec.Command("sh", "-c", target).Run()
	w.Write([]byte("ok"))
}

func safeHandler(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("safe"))
}

func main() {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return next
	})
	r.Get("/run/{cmd}", cmdHandler)
	r.HandleFunc("/ctx/{name}", ctxHandler)
	r.Method("POST", "/method/{cmd}", http.HandlerFunc(cmdHandler))
	r.MethodFunc("PUT", "/method-func/{cmd}", cmdHandler)
	r.Mount("/mounted", http.HandlerFunc(mountHandler))
	r.Get("/safe", safeHandler)
	r.NotFound(safeHandler)
	r.MethodNotAllowed(safeHandler)
	_ = context.Background
}
