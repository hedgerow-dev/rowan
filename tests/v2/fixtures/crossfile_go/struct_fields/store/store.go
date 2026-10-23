package store

import "os"

type Pair struct {
	Dir  string
	Name string
}

// Wrap keeps the name in its own field, beside a fixed directory.
func Wrap(name string) Pair {
	return Pair{Dir: "/data/models", Name: name}
}

func OpenDir(p Pair) {
	os.ReadFile(p.Dir) // expect: http_input
}
