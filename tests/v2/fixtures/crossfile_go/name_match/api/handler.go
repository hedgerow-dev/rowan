package api

import (
	"net/http"

	"example.com/app/tools"
)

func Run(w http.ResponseWriter, r *http.Request) {
	for _, t := range tools.All() {
		t.RunScript(r.FormValue("script"))
	}
}
