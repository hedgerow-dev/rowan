package xss

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func ginHTML(c *gin.Context) {
	name := c.Query("name")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<h1>"+name+"</h1>")) // expect: http_input
}

func echoHTML(c echo.Context) error {
	msg := c.QueryParam("msg")
	return c.HTML(http.StatusOK, "<p>"+msg+"</p>") // expect: http_input
}

func fiberHTML(c *fiber.Ctx) error {
	msg := c.Query("msg")
	c.Set("Content-Type", "text/html; charset=utf-8")
	return c.SendString("<p>" + msg + "</p>") // expect: http_input
}

func fiberHTMLType(c *fiber.Ctx) error {
	msg := c.Query("msg")
	c.Type("html")
	return c.SendString("<p>" + msg + "</p>") // expect: http_input
}
