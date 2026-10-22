package command

import (
	"context"
	"os/exec"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/openai/openai-go"
	goopenai "github.com/sashabaranov/go-openai"
)

func suggestOpenAI(ctx context.Context, client openai.Client, task string) error {
	resp, err := client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:    openai.ChatModelGPT4o,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage(task)},
	})
	if err != nil {
		return err
	}
	return exec.CommandContext(ctx, "sh", "-c", resp.Choices[0].Message.Content).Run() // expect: llm_output
}

func suggestAnthropic(ctx context.Context, client anthropic.Client, task string) error {
	msg, err := client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     anthropic.ModelClaudeSonnet4_5,
		MaxTokens: 512,
		Messages:  []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(task))},
	})
	if err != nil {
		return err
	}
	command := msg.Content[0].Text
	return exec.Command("bash", "-c", command).Run() // expect: llm_output
}

func suggestLegacy(ctx context.Context, client *goopenai.Client, task string) error {
	resp, err := client.CreateChatCompletion(ctx, goopenai.ChatCompletionRequest{
		Model:    goopenai.GPT4o,
		Messages: []goopenai.ChatCompletionMessage{{Role: goopenai.ChatMessageRoleUser, Content: task}},
	})
	if err != nil {
		return err
	}
	return exec.Command("sh", "-c", resp.Choices[0].Message.Content).Run() // expect: llm_output
}
