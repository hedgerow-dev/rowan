package ssrf

import (
	"context"
	"io"
	"net/http"
)

func proxy(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(r.URL.Query().Get("url")) // expect: http_input
	if err != nil {
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func webhook(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("callback")
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, target, nil) // expect: http_input
	http.DefaultClient.Do(req)
}

type fetcher struct {
	httpClient *http.Client
}

func (f *fetcher) preview(w http.ResponseWriter, r *http.Request) {
	f.httpClient.Get(r.Header.Get("X-Preview-Url")) // expect: http_input
}

func ping(client *http.Client, w http.ResponseWriter, r *http.Request) {
	client.Head(r.PathValue("host")) // expect: http_input
}
