package sql

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mark3labs/mcp-go/mcp"
)

type repo struct{ db *sql.DB }

func (p *repo) search(w http.ResponseWriter, r *http.Request) {
	p.db.Query("SELECT id FROM users WHERE name = $1", r.URL.Query().Get("name"))
	p.db.QueryRowContext(r.Context(), "SELECT * FROM orders WHERE id = ?", r.PathValue("id"))
}

func (p *repo) searchTickets(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	q := request.GetString("query", "")
	rows, err := p.db.QueryContext(ctx, "SELECT id FROM tickets WHERE subject LIKE $1", "%"+q+"%")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	defer rows.Close()
	return mcp.NewToolResultText("ok"), nil
}

func (p *repo) gin(c *gin.Context) {
	p.db.Exec("UPDATE users SET name = $1 WHERE id = $2", c.PostForm("name"), c.Param("id"))
}

func (p *repo) contexts(c *gin.Context) {
	p.db.Query("SELECT id FROM contexts WHERE owner = $1", c.Query("owner"))
	p.db.Exec("UPDATE user_context SET v = $1 WHERE id = $2", c.PostForm("v"), c.Param("id"))
}
