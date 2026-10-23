package api

import (
	"net/http"
	"os"

	"example.com/app/store"
)

// Normalize hands the name back. GetModel looks a model up by that name and returns
// the stored record, so the path Open gets is the store's; ModelPath builds its path
// from the name, so the path Read gets is the caller's.
func Load(w http.ResponseWriter, r *http.Request) {
	name := store.Normalize(r.URL.Query().Get("model"))
	m := store.GetModel(name)
	store.Open(m.Path)
	store.Read(store.ModelPath(name))
}

// The same lookup with the sink in this function.
func OpenHere(w http.ResponseWriter, r *http.Request) {
	name := store.Normalize(r.URL.Query().Get("model"))
	m := store.GetModel(name)
	os.Open(m.Path)
}
