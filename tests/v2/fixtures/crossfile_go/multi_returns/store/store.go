package store

// Split hands the name back as its second value; the first is fixed.
func Split(name string) (string, string) {
	return "/data/models", name
}

// Swap hands Split's values back in the other order.
func Swap(name string) (string, string) {
	dir, raw := Split(name)
	return raw, dir
}

type Model struct {
	Path string
}

type Server struct{}

// Load returns the name first and a model with a fixed path second, as ollama's
// scheduleRunner returns a runner first and the model second.
func (s *Server) Load(name string) (string, *Model, error) {
	m := &Model{Path: "/data/models/default"}
	return name, m, nil
}
