package api

import (
	"encoding/json"
	"net/http"
	"os"

	"example.com/app/store"
)

// The field written from the name reaches the sink.
func Named(w http.ResponseWriter, r *http.Request) {
	p := store.Wrap(r.FormValue("name"))
	os.ReadFile(p.Name) // expect: http_input
}

// A struct decoded whole from the body is tainted in every field.
func Decoded(w http.ResponseWriter, r *http.Request) {
	var p store.Pair
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		return
	}
	store.OpenDir(p)
}
