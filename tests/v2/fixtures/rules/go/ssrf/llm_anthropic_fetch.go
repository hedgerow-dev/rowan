package ssrf

import (
	"context"
	"net/http"

	"github.com/anthropics/anthropic-sdk-go"
)

func factCheck(ctx context.Context, client anthropic.Client, claim string) error {
	params := anthropic.MessageNewParams{
		Model:     anthropic.ModelClaudeSonnet4_5,
		MaxTokens: 256,
		Messages:  []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock("Cite a URL for: " + claim))},
	}
	msg, err := client.Messages.New(ctx, params)
	if err != nil {
		return err
	}
	citation := msg.Content[0].Text
	_, err = http.Get(citation) // expect: llm_output
	return err
}
