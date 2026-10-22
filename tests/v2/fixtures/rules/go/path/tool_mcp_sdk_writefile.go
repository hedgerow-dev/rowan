package path

import (
	"context"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type saveInput struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

func save(ctx context.Context, req *mcp.CallToolRequest, in saveInput) (*mcp.CallToolResult, any, error) {
	f, err := os.OpenFile(in.Path, os.O_CREATE|os.O_WRONLY, 0o644) // expect: tool_param
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	_, err = f.WriteString(in.Content)
	return nil, nil, err
}
