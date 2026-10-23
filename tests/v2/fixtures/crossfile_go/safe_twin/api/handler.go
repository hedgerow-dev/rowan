package api

import (
	"net/http"

	"example.com/app/runner"
)

func Ping(w http.ResponseWriter, r *http.Request) {
	out, _ := runner.Ping(r.URL.Query().Get("host"))
	w.Write(out)
}
