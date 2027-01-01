package path

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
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

func extOnlySafe(w http.ResponseWriter, r *http.Request) {
	ext := filepath.Ext(r.URL.Query().Get("filename"))
	f, err := os.Open(filepath.Join("/srv/icons", "default"+ext))
	if err != nil {
		return
	}
	defer f.Close()
	io.Copy(w, f)
}

func requestContextSafe(c *gin.Context) {
	_, _ = io.ReadAll(c.Request.Body)
	dir, _ := c.Request.Context().Value("dir").(string)
	f, err := os.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		return
	}
	defer f.Close()
}

func safeScalarsAndUuid(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("id")
	id, err := uuid.Parse(raw)
	if err != nil {
		return
	}
	digest := hex.EncodeToString([]byte(raw))
	short := fmt.Sprintf("%08x", raw)
	num, err := strconv.Atoi(r.URL.Query().Get("num"))
	if err != nil {
		return
	}
	f, err := os.Open(filepath.Join("/srv/items", id.String()+"_"+digest+"_"+short+"_"+strconv.Itoa(num)))
	if err != nil {
		return
	}
	defer f.Close()
	io.Copy(w, f)
}
