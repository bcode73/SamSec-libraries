package engine

// State is a per-user, per-level bag of values that the storage layer persists
// across restarts. Values survive a JSON round-trip, so numbers may come back
// as float64; the accessors below normalize that.
type State struct {
	data map[string]any
}

// NewState wraps an existing map (nil is fine) as mutable level state.
func NewState(m map[string]any) *State {
	if m == nil {
		m = map[string]any{}
	}
	return &State{data: m}
}

// Data returns the underlying map for persistence.
func (s *State) Data() map[string]any { return s.data }

// Str returns the string stored at key, or "".
func (s *State) Str(key string) string {
	if v, ok := s.data[key].(string); ok {
		return v
	}
	return ""
}

// SetStr stores a string.
func (s *State) SetStr(key, val string) { s.data[key] = val }

// Bool returns the bool stored at key, or false.
func (s *State) Bool(key string) bool {
	if v, ok := s.data[key].(bool); ok {
		return v
	}
	return false
}

// SetBool stores a bool.
func (s *State) SetBool(key string, val bool) { s.data[key] = val }

// Int returns the int stored at key, tolerating JSON's float64.
func (s *State) Int(key string) int {
	switch v := s.data[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return 0
}

// SetInt stores an int.
func (s *State) SetInt(key string, val int) { s.data[key] = val }

// Inc increments the int at key and returns the new value.
func (s *State) Inc(key string) int {
	n := s.Int(key) + 1
	s.data[key] = n
	return n
}
