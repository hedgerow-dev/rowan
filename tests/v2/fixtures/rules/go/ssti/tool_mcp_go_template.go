package ssti

import (
	"bytes"
	"context"
	"text/template"

	"github.com/mark3labs/mcp-go/mcp"
)

func renderTool(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	raw := req.GetString("template", "")
	tpl, err := template.New("tool").Parse(raw) // expect: tool_param
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	var buf bytes.Buffer
	tpl.Execute(&buf, nil)
	return mcp.NewToolResultText(buf.String()), nil
}
