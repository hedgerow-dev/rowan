package ssti

import (
	"bytes"
	"context"
	"text/template"

	"github.com/openai/openai-go"
)

func llmTemplate(ctx context.Context, client *openai.Client) (string, error) {
	resp, err := client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{})
	if err != nil {
		return "", err
	}
	tpl, err := template.New("gen").Parse(resp.Choices[0].Message.Content) // expect: llm_output
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	tpl.Execute(&buf, nil)
	return buf.String(), nil
}
