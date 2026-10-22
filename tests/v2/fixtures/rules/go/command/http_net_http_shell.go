package command

import (
	"encoding/json"
	"net/http"
	"os/exec"

	"github.com/go-chi/chi/v5"
)

type pingRequest struct {
	Host string `json:"host"`
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output() // expect: http_input
	w.Write(out)
}

func lookup(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	exec.CommandContext(r.Context(), "/bin/bash", "-c", "dig "+name).Run() // expect: http_input
}

func trace(w http.ResponseWriter, r *http.Request) {
	var req pingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	exec.Command("sh", "-c", "traceroute "+req.Host).Run() // expect: http_input
}

func archive(w http.ResponseWriter, r *http.Request) {
	dir := chi.URLParam(r, "dir")
	exec.Command("bash", "-lc", "tar czf /tmp/out.tgz "+dir).Run() // expect: http_input
}
