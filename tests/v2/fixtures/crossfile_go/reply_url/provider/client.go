package provider

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
)

type Prediction struct {
	URLs struct {
		Stream string `json:"stream"`
	} `json:"urls"`
}

type Client struct {
	httpClient *http.Client
}

// The prompt goes only into the request body, sent to the configured host.
func (c *Client) Create(url string, input map[string]interface{}) (*Prediction, error) {
	body := map[string]interface{}{"input": input}
	data, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewBuffer(data))
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(resp.Body)
	var p Prediction
	json.Unmarshal(reply, &p)
	return &p, nil
}

func Stream(url string) error {
	req, err := http.NewRequest(http.MethodGet, url, nil) // expect: http_input
	if err != nil {
		return err
	}
	_, err = http.DefaultClient.Do(req)
	return err
}

// Same shape inside one file: Chat creates the prediction, then reads the
// stream URL from the reply.
func (c *Client) Chat(prompt string) error {
	p, err := c.Create("https://api.example.com/v1/predictions", buildInput(prompt))
	if err != nil {
		return err
	}
	return c.read(p.URLs.Stream)
}

func buildInput(prompt string) map[string]interface{} {
	return map[string]interface{}{"prompt": prompt}
}

func (c *Client) read(url string) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	_, err = c.httpClient.Do(req)
	return err
}
