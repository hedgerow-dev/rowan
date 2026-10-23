package store

import (
	"os"
	"strings"
)

type Model struct {
	Name string
	Path string
}

var models []*Model

func Normalize(s string) string {
	return strings.ToLower(s)
}

func GetModel(name string) *Model {
	for _, m := range models {
		if m.Name == name {
			return m
		}
	}
	return nil
}

func ModelPath(name string) string {
	return "/models/" + name
}

func Open(path string) {
	os.Open(path)
}

func Read(path string) {
	os.ReadFile(path) // expect: http_input
}
