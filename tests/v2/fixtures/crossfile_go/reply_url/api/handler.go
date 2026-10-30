package api

import (
	"net/http"

	"example.com/app/provider"
)

// The stream URL comes back in the fixed host's reply: the prompt does not
// choose it.
func Predict(w http.ResponseWriter, r *http.Request) {
	var c provider.Client
	p, err := c.Create("https://api.example.com/v1/predictions", map[string]interface{}{"prompt": r.FormValue("prompt")})
	if err != nil {
		return
	}
	provider.Stream(p.URLs.Stream)
}

// Here the input is the URL itself.
func Watch(w http.ResponseWriter, r *http.Request) {
	provider.Stream(r.FormValue("stream"))
}

func Chat(w http.ResponseWriter, r *http.Request) {
	var c provider.Client
	c.Chat(r.FormValue("prompt"))
}
