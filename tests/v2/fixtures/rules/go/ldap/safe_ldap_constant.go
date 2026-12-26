package ldapcheck

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func constantSearch(w http.ResponseWriter, r *http.Request, conn *ldap.Conn) {
	_ = r.URL.Query().Get("user")
	req := ldap.NewSearchRequest(
		"dc=example,dc=com",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(objectClass=person)",
		[]string{"dn", "cn"},
		nil,
	)
	conn.Search(req)
}
