package xss

import (
	"context"
	"html/template"
	"net/http"

	"github.com/openai/openai-go"
)

func llmHTML(w http.ResponseWriter, r *http.Request, client *openai.Client) {
	resp, err := client.Chat.Completions.New(context.Background(), openai.ChatCompletionNewParams{})
	if err != nil {
		return
	}
	content := template.HTML(resp.Choices[0].Message.Content) // expect: llm_output
	t := template.Must(template.New("ai").Parse("<div>{{.}}</div>"))
	t.Execute(w, content)
}
