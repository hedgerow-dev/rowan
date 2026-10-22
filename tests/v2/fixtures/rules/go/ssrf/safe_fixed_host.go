package ssrf

import (
	"context"
	"fmt"
	"net/http"

	"github.com/mark3labs/mcp-go/mcp"
)

const apiBase = "https://api.example.com/v1/"

func user(w http.ResponseWriter, r *http.Request) {
	http.Get("https://api.example.com/users/" + r.URL.Query().Get("id"))
	http.Get(fmt.Sprintf("https://api.example.com/orders/%s", r.PathValue("order")))
}

func lookup(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", apiBase+request.GetString("path", ""), nil)
	http.DefaultClient.Do(req)
	return mcp.NewToolResultText("ok"), nil
}
