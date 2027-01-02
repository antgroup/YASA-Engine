package main

import (
	"net/http"
	"os/exec"

	"github.com/julienschmidt/httprouter"
)

func paramHandler(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	cmd := ps.ByName("cmd")
	exec.Command("sh", "-c", cmd).Run()
	w.Write([]byte("ok"))
}

func queryHandler(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	target := r.URL.Query().Get("target")
	exec.Command("sh", "-c", target).Run()
	w.Write([]byte("ok"))
}

func handlerFuncHandler(w http.ResponseWriter, r *http.Request) {
	value := r.URL.Query().Get("value")
	exec.Command("sh", "-c", value).Run()
	w.Write([]byte("ok"))
}

func safeHandler(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("safe"))
}

func main() {
	router := httprouter.New()
	router.GET("/run/:cmd", paramHandler)
	router.POST("/query", queryHandler)
	router.Handle("PUT", "/handle/:cmd", paramHandler)
	router.HandlerFunc("PATCH", "/handler-func", handlerFuncHandler)
	router.Handler("DELETE", "/handler", http.HandlerFunc(handlerFuncHandler))
	router.GET("/safe", safeHandler)
}
