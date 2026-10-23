package store

type Pair struct {
	Dir  string
	Name string
}

// Wrap keeps the name in its own field, beside a fixed directory.
func Wrap(name string) Pair {
	return Pair{Dir: "/data/models", Name: name}
}
