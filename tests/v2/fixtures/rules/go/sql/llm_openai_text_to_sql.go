package sql

import (
	"context"
	"database/sql"

	"github.com/openai/openai-go"
)

func answer(ctx context.Context, client openai.Client, db *sql.DB, question string) error {
	resp, err := client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:    openai.ChatModelGPT4o,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Write SQL for: " + question)},
	})
	if err != nil {
		return err
	}
	query := resp.Choices[0].Message.Content
	_, err = db.QueryContext(ctx, query) // expect: llm_output
	return err
}

func answerResponses(ctx context.Context, client openai.Client, db *sql.DB, question string) error {
	resp, err := client.Responses.New(ctx, openai.ResponseNewParams{Model: openai.ChatModelGPT4o})
	if err != nil {
		return err
	}
	_, err = db.Exec("DELETE FROM cache WHERE " + resp.OutputText()) // expect: llm_output
	return err
}
