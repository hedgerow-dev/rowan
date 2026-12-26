package ssti

import (
	"html/template"
	"net/http"
)

func literalTemplate(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	t := template.Must(template.New("greeting").Parse("<h1>Hello {{.}}</h1>"))
	t.Execute(w, name)
}
