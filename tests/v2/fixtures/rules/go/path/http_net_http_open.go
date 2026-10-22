package path

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
)

const uploads = "/srv/uploads"

func download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	f, err := os.Open(filepath.Join(uploads, name)) // expect: http_input
	if err != nil {
		return
	}
	defer f.Close()
	io.Copy(w, f)
}

func serve(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join(uploads, r.PathValue("name"))) // expect: http_input
}

func upload(w http.ResponseWriter, r *http.Request) {
	file, header, err := r.FormFile("file")
	if err != nil {
		return
	}
	defer file.Close()
	out, _ := os.Create(filepath.Join(uploads, header.Filename)) // expect: http_input
	defer out.Close()
	io.Copy(out, file)
}

func remove(w http.ResponseWriter, r *http.Request) {
	os.RemoveAll(filepath.Clean(uploads + "/" + r.Header.Get("X-Dir"))) // expect: http_input
}
