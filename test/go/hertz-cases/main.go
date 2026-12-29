package main

import (
	"context"
	"os/exec"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
)

func queryHandler(ctx context.Context, c *app.RequestContext) {
	cmd := c.Query("cmd")
	exec.Command("sh", "-c", cmd).Run()
	c.String(200, "ok")
}

func paramHandler(ctx context.Context, c *app.RequestContext) {
	name := c.Param("name")
	exec.Command("sh", "-c", name).Run()
	c.String(200, "ok")
}

func safeHandler(ctx context.Context, c *app.RequestContext) {
	c.String(200, "safe")
}

func main() {
	h := server.Default()
	h.GET("/run", queryHandler)
	h.POST("/param/:name", paramHandler)
	h.Any("/safe", safeHandler)
	g := h.Group("/api")
	g.GET("/safe", safeHandler)
	h.NoRoute(safeHandler)
	h.NoMethod(safeHandler)
	h.Spin()
}
