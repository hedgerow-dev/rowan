package api

import (
	"net/http"
	"os"

	"example.com/app/store"
)

// Only the Name field holds the name; Dir is fixed.
func Dir(w http.ResponseWriter, r *http.Request) {
	p := store.Wrap(r.FormValue("name"))
	os.ReadFile(p.Dir)
}
