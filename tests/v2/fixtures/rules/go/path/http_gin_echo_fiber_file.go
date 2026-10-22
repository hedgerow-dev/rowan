package path

import (
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func ginFile(c *gin.Context) {
	c.File(filepath.Join("/srv/static", c.Param("path"))) // expect: http_input
}

func ginRead(c *gin.Context) {
	data, _ := os.ReadFile("/srv/notes/" + c.Query("note")) // expect: http_input
	c.Data(200, "text/plain", data)
}

func echoAttachment(c echo.Context) error {
	return c.Attachment(filepath.Join("/srv/reports", c.QueryParam("r")), "report.pdf") // expect: http_input
}

func fiberDownload(c *fiber.Ctx) error {
	return c.Download("/srv/files/" + c.Params("name")) // expect: http_input
}
