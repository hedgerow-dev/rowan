package path

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
	"github.com/mark3labs/mcp-go/mcp"
)

func baseDownload(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("file"))
	f, err := os.Open(filepath.Join("/srv/uploads", name))
	if err != nil {
		return
	}
	defer f.Close()
	io.Copy(w, f)
}

func baseUpload(w http.ResponseWriter, r *http.Request) {
	_, header, err := r.FormFile("file")
	if err != nil {
		return
	}
	os.Create(filepath.Join("/srv/uploads", filepath.Base(header.Filename)))
}

func baseGin(c *gin.Context) {
	c.File(filepath.Join("/srv/static", filepath.Base(c.Param("path"))))
}

func baseTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	data, err := os.ReadFile(filepath.Join("/var/lib/notes", filepath.Base(request.GetString("path", ""))))
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}
