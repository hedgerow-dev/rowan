package path

import (
	"context"
	"os"
	"path/filepath"

	"github.com/mark3labs/mcp-go/mcp"
)

const notesRoot = "/var/lib/notes"

func readNote(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	p := request.GetString("path", "")
	data, err := os.ReadFile(filepath.Join(notesRoot, p)) // expect: tool_param
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

func writeNote(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := mcp.ParseString(request, "name", "")
	body := request.GetString("body", "")
	err := os.WriteFile(filepath.Join(notesRoot, name), []byte(body), 0o600) // expect: tool_param
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText("saved"), nil
}
