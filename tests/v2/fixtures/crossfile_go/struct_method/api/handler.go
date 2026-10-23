package api

import (
	"net/http"

	"example.com/app/runner"
)

type Server struct {
	run *runner.Runner
	log runner.Logger
}

func (s *Server) Handle(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	s.log.Exec(q)
	s.run.Exec(q)
}

func Direct(w http.ResponseWriter, r *http.Request) {
	rn := runner.New("/tmp")
	rn.Exec(r.FormValue("cmd"))
}
