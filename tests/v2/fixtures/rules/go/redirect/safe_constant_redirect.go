package redirect

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func netHTTPSafe(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/login", http.StatusFound)
}

func ginSafe(c *gin.Context) {
	c.Redirect(http.StatusFound, "/dashboard")
}

func echoSafe(c echo.Context) error {
	return c.Redirect(http.StatusFound, "/home")
}

func fiberSafe(c *fiber.Ctx) error {
	return c.Redirect("/account", http.StatusFound)
}
