package sql

import (
	"context"
	"database/sql"

	"github.com/mark3labs/mcp-go/mcp"
)

type tickets struct {
	db *sql.DB
}

func (t *tickets) search(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	q := request.GetString("query", "")
	rows, err := t.db.QueryContext(ctx, "SELECT id FROM tickets WHERE subject LIKE '%"+q+"%'") // expect: tool_param
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	defer rows.Close()
	return mcp.NewToolResultText("ok"), nil
}

func (t *tickets) runSQL(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	stmt, _ := request.RequireString("sql")
	t.db.Exec(stmt) // expect: tool_param
	return mcp.NewToolResultText("done"), nil
}
