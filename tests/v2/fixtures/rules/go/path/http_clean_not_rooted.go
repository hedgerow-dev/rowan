package path

import (
	"net/http"
	"os"
	"path/filepath"
)

const notRooted = "/srv/files"

// Near misses of the rooted clean: each still climbs out of the base.

func cleanUnrooted(w http.ResponseWriter, r *http.Request) {
	// Clean("../../etc/passwd") keeps its "..".
	data, _ := os.ReadFile(filepath.Join(notRooted, filepath.Clean(r.URL.Query().Get("p")))) // expect: http_input
	w.Write(data)
}

func rootedNotCleanFirst(w http.ResponseWriter, r *http.Request) {
	// Join cleans after joining: "/srv/files" + "/../../etc" is "/etc".
	data, _ := os.ReadFile(filepath.Join(notRooted, "/"+r.URL.Query().Get("p"))) // expect: http_input
	w.Write(data)
}

func rootedCleanAlone(w http.ResponseWriter, r *http.Request) {
	// Not joined onto a base: "/etc/passwd" is read as it is.
	data, _ := os.ReadFile(filepath.Clean("/" + r.URL.Query().Get("p"))) // expect: http_input
	w.Write(data)
}

func rootedCleanAsBase(w http.ResponseWriter, r *http.Request) {
	// The cleaned value is the base the rest is joined onto.
	data, _ := os.ReadFile(filepath.Join(filepath.Clean("/"+r.URL.Query().Get("p")), "index.html")) // expect: http_input
	w.Write(data)
}
