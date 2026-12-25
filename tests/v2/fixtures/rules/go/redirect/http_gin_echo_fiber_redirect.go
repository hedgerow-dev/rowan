package redirect

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func ginRedirect(c *gin.Context) {
	c.Redirect(http.StatusFound, c.Query("next")) // expect: http_input
}

func echoRedirect(c echo.Context) error {
	return c.Redirect(http.StatusFound, c.QueryParam("next")) // expect: http_input
}

func fiberRedirect(c *fiber.Ctx) error {
	return c.Redirect(c.Query("next"), http.StatusFound) // expect: http_input
}
