package path

import (
	"context"
	"os"

	goopenai "github.com/sashabaranov/go-openai"
)

func findLog(ctx context.Context, client *goopenai.Client, question string) ([]byte, error) {
	resp, err := client.CreateChatCompletion(ctx, goopenai.ChatCompletionRequest{
		Model:    goopenai.GPT4o,
		Messages: []goopenai.ChatCompletionMessage{{Role: goopenai.ChatMessageRoleUser, Content: question}},
	})
	if err != nil {
		return nil, err
	}
	logPath := resp.Choices[0].Message.Content
	return os.ReadFile(logPath) // expect: llm_output
}
