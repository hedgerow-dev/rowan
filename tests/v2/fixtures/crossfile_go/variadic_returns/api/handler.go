package api

import (
	"net/http"
	"os/exec"

	"example.com/app/runner"
)

func Echo(w http.ResponseWriter, r *http.Request) {
	runner.Shell(r.Context(), "echo", r.FormValue("msg"))
}

func Build(w http.ResponseWriter, r *http.Request) {
	script, _ := runner.Build(r.FormValue("cmd"))
	exec.Command("sh", "-c", script).Run() // expect: http_input
}

// The tool name reaches only the error Lookup returns, never the program it picks.
func Tool(w http.ResponseWriter, r *http.Request) {
	bin, err := runner.Lookup(r.FormValue("tool"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	exec.Command(bin).Run()
}

func Say(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", runner.Echo(r.FormValue("s"))).Run() // expect: http_input
}
