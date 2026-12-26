package xss

import (
	"html/template"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func autoEscapedTemplate(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	t := template.Must(template.New("hello").Parse("<h1>Hello {{.}}</h1>"))
	t.Execute(w, name)
}

func ginPlainData(c *gin.Context) {
	name := c.Query("name")
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(name))
}

func echoPlain(c echo.Context) error {
	return c.String(http.StatusOK, c.QueryParam("msg"))
}

func fiberPlain(c *fiber.Ctx) error {
	return c.SendString(c.Query("msg"))
}
