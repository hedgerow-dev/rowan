package ssti

import (
	"html/template"
	"net/http"
	texttemplate "text/template"
)

func htmlTemplateParse(w http.ResponseWriter, r *http.Request) {
	src := r.URL.Query().Get("tpl")
	t, err := template.New("page").Parse(src) // expect: http_input
	if err != nil {
		return
	}
	t.Execute(w, nil)
}

func textTemplateParse(w http.ResponseWriter, r *http.Request) {
	src := r.FormValue("tpl")
	t, err := texttemplate.New("mail").Parse(src) // expect: http_input
	if err != nil {
		return
	}
	t.Execute(w, nil)
}

func chainedTemplateParse(w http.ResponseWriter, r *http.Request) {
	src := r.URL.Query().Get("tpl")
	t := template.New("x")
	if _, err := t.Parse(src); err != nil { // expect: http_input
		return
	}
	t.Execute(w, nil)
}
