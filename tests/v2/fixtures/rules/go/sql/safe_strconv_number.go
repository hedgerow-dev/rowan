package sql

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
)

func page(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		return
	}
	db.Query(fmt.Sprintf("SELECT * FROM items LIMIT %d", limit))
}

func byID(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	db.Exec("DELETE FROM items WHERE id = " + strconv.FormatInt(id, 10))
}
