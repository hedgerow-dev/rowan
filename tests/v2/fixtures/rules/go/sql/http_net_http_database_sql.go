package sql

import (
	"database/sql"
	"fmt"
	"net/http"
)

type handler struct {
	db *sql.DB
}

func (h *handler) search(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := h.db.Query("SELECT id FROM users WHERE name = '" + name + "'") // expect: http_input
	if err != nil {
		return
	}
	defer rows.Close()
}

func (h *handler) byID(w http.ResponseWriter, r *http.Request) {
	q := fmt.Sprintf("SELECT * FROM orders WHERE id = %s", r.PathValue("id"))
	h.db.QueryRowContext(r.Context(), q) // expect: http_input
}

func remove(store *sql.DB, w http.ResponseWriter, r *http.Request) {
	store.Exec("DELETE FROM sessions WHERE token = '" + r.Header.Get("X-Token") + "'") // expect: http_input
}

func sortBy(tx *sql.Tx, w http.ResponseWriter, r *http.Request) {
	tx.QueryContext(r.Context(), "SELECT * FROM items ORDER BY "+r.FormValue("sort")) // expect: http_input
}
