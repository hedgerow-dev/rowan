package api

import (
	"net/http"
	"os"

	"example.com/app/store"
)

// Only the second value Split returns holds the name.
func Fixed(w http.ResponseWriter, r *http.Request) {
	dir, _ := store.Split(r.FormValue("name"))
	os.ReadFile(dir)
}

func Raw(w http.ResponseWriter, r *http.Request) {
	_, raw := store.Split(r.FormValue("name"))
	os.ReadFile(raw) // expect: http_input
}

// Swap returns the name first, through a multi-value assignment of its own.
func Swapped(w http.ResponseWriter, r *http.Request) {
	raw, dir := store.Swap(r.FormValue("name"))
	os.ReadFile(dir)
	os.ReadFile(raw) // expect: http_input
}

// A plain assignment, not a declaration.
func Assigned(w http.ResponseWriter, r *http.Request) {
	var dir, raw string
	dir, raw = store.Split(r.FormValue("name"))
	os.ReadFile(dir)
	os.ReadFile(raw) // expect: http_input
}

// The name comes back first; the model's path is the server's own.
func Method(w http.ResponseWriter, r *http.Request, s *store.Server) {
	name, m, err := s.Load(r.FormValue("name"))
	if err != nil {
		return
	}
	os.ReadFile(m.Path)
	os.ReadFile(name) // expect: http_input
}
