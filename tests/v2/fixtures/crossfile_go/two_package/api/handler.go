package api

import (
	"encoding/json"
	"net/http"

	"example.com/app/runner"
)

type traceRequest struct {
	Host string `json:"host"`
}

func Ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, err := runner.Ping(host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(out)
}

func Trace(w http.ResponseWriter, r *http.Request) {
	var req traceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return
	}
	runner.Trace(req.Host)
}
