package command

import (
	"os/exec"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

func runTool(c *gin.Context) {
	tool := c.Query("tool")
	out, _ := exec.Command(tool, "--version").Output() // expect: http_input
	c.String(200, string(out))
}

type job struct {
	Script string `json:"script"`
}

func runJob(c *gin.Context) {
	var j job
	if err := c.ShouldBindJSON(&j); err != nil {
		return
	}
	exec.Command("sh", "-c", j.Script).Run() // expect: http_input
}

func echoRun(c echo.Context) error {
	return exec.Command("sh", "-c", "convert "+c.FormValue("file")).Run() // expect: http_input
}
