package api

import (
	"net/http"

	"example.com/app/executor"
)

func Run(w http.ResponseWriter, r *http.Request) {
	ex := executor.Pick(r.URL.Query().Has("dry"))
	ex.Execute(r.FormValue("cmd"))
}
