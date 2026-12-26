package jwtcheck

import (
	"context"

	"github.com/golang-jwt/jwt/v5"
	"github.com/mark3labs/mcp-go/mcp"
)

func parseToolJWT(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	tok := req.GetString("token", "")
	claims := jwt.MapClaims{}
	parser := jwt.NewParser()
	parser.ParseUnverified(tok, claims) // expect: tool_param
	return mcp.NewToolResultText("ok"), nil
}
