package ldapcheck

import (
	"context"

	"github.com/go-ldap/ldap/v3"
	"github.com/mark3labs/mcp-go/mcp"
)

func toolSearch(ctx context.Context, req mcp.CallToolRequest, conn *ldap.Conn) (*mcp.CallToolResult, error) {
	filter := "(cn=" + req.GetString("name", "") + ")"
	searchReq := ldap.NewSearchRequest(
		"dc=example,dc=com",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter, // expect: tool_param
		[]string{"dn"},
		nil,
	)
	conn.Search(searchReq)
	return mcp.NewToolResultText("ok"), nil
}
