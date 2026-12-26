package xss

import (
	"html/template"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

func constantTemplateHTML(w http.ResponseWriter, r *http.Request) {
	snippet := template.HTML("<strong>OK</strong>")
	t := template.Must(template.New("ok").Parse("<div>{{.}}</div>"))
	t.Execute(w, snippet)
}

func constantGinHTML(c *gin.Context) {
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<h1>Welcome</h1>"))
}

func constantEchoHTML(c echo.Context) error {
	return c.HTML(http.StatusOK, "<p>Static page</p>")
}
