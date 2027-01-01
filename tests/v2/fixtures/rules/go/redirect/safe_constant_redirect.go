package redirect

import (
	"fmt"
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

func fixedPrefixSafe(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	http.Redirect(w, r, "/render.m3u8?auth="+id, http.StatusFound)
	http.Redirect(w, r, "https://example.com/cb?next="+id, http.StatusFound)
}

func sprintfPrefixSafe(c *gin.Context) {
	id := c.Query("id")
	c.Redirect(http.StatusFound, "/users/"+id)
}

func afterBaseSafe(w http.ResponseWriter, r *http.Request, base string) {
	id := r.URL.Query().Get("id")
	http.Redirect(w, r, fmt.Sprintf("%s/login?next=%s", base, id), http.StatusFound)
	http.Redirect(w, r, base+"/cb?id="+id, http.StatusFound)
}
