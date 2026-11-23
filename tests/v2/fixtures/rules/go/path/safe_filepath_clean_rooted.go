package path

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const cleanRoot = "/srv/files"

// Cleaning a rooted path drops every "..", and filepath.Join appends it under
// the base, so the result cannot climb out of the base.

func cleanRootedInline(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(filepath.Join(cleanRoot, filepath.Clean("/"+r.URL.Query().Get("p"))))
	w.Write(data)
}

func cleanRootedSeparator(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("p")
	full := filepath.Join(cleanRoot, "public", filepath.Clean(string(filepath.Separator)+name))
	data, _ := os.ReadFile(full)
	w.Write(data)
}

var errOutside = errors.New("outside the root")

// The helper shape: a base handed in, the rooted clean, then a prefix check.
func rootedUnder(base, user string) (string, error) {
	p := filepath.Join(base, filepath.Clean("/"+user))
	if !strings.HasPrefix(p, base+string(os.PathSeparator)) {
		return "", errOutside
	}
	return p, nil
}

func cleanRootedHelper(w http.ResponseWriter, r *http.Request) {
	p, err := rootedUnder(cleanRoot, r.URL.Query().Get("p"))
	if err != nil {
		return
	}
	data, _ := os.ReadFile(p)
	w.Write(data)
}
