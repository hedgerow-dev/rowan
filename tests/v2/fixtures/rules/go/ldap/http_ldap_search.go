package ldapcheck

import (
	"fmt"
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func searchByUser(w http.ResponseWriter, r *http.Request, conn *ldap.Conn) {
	user := r.URL.Query().Get("user")
	filter := fmt.Sprintf("(uid=%s)", user)
	req := ldap.NewSearchRequest(
		"dc=example,dc=com",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter, // expect: http_input
		[]string{"dn", "cn"},
		nil,
	)
	conn.Search(req)
}

func searchByBaseDN(w http.ResponseWriter, r *http.Request, conn *ldap.Conn) {
	ou := r.URL.Query().Get("ou")
	baseDN := "ou=" + ou + ",dc=example,dc=com"
	req := ldap.NewSearchRequest(
		baseDN, // expect: http_input
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(objectClass=person)",
		[]string{"dn"},
		nil,
	)
	conn.Search(req)
}
