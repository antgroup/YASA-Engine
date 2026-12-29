package main

import (
	"os"
	"os/exec"

	"github.com/labstack/echo/v4"
)

func runCmd(c echo.Context) error {
	cmd := c.QueryParam("cmd")
	exec.Command("sh", "-c", cmd).Run()
	return c.String(200, "ok")
}

func readParam(c echo.Context) error {
	name := c.Param("name")
	exec.Command("sh", "-c", name).Run()
	return c.String(200, "ok")
}

type payload struct {
	Cmd string `json:"cmd" form:"cmd"`
}

func bindHandler(c echo.Context) error {
	var p payload
	c.Bind(&p)
	exec.Command("sh", "-c", p.Cmd).Run()
	return c.String(200, "ok")
}

func fileHandler(c echo.Context) error {
	name := c.QueryParam("file")
	c.File(name)
	return c.String(200, "ok")
}

func safeHandler(c echo.Context) error {
	return c.String(200, "safe")
}

func customError(err error, c echo.Context) {
	c.String(500, err.Error())
}

func main() {
	e := echo.New()
	e.GET("/run", runCmd)
	e.POST("/param/:name", readParam)
	e.POST("/bind", bindHandler)
	api := e.Group("/api")
	api.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error { return next(c) }
	})
	api.GET("/file", fileHandler)
	e.GET("/safe", safeHandler)
	e.HTTPErrorHandler = customError
	_ = os.Args
	e.Start(":8080")
}
