package proxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

// Txn is one recorded request/response pair. Bodies are stored as raw bytes and
// marshal to base64 in JSON. A Txn is what the repeater replays.
type Txn struct {
	Index    int         `json:"index"`
	Time     time.Time   `json:"time"`
	Method   string      `json:"method"`
	URL      string      `json:"url"`
	Host     string      `json:"host"`
	ReqHdr   http.Header `json:"req_headers"`
	ReqBody  []byte      `json:"req_body,omitempty"`
	Status   int         `json:"status"`
	RespHdr  http.Header `json:"resp_headers,omitempty"`
	RespBody []byte      `json:"resp_body,omitempty"`
	Modified bool        `json:"modified,omitempty"`
	Note     string      `json:"note,omitempty"`
	DurMS    int64       `json:"duration_ms"`
}

// History records transactions in memory and, when a path is given, appends
// each one to a JSONL file as it completes.
type History struct {
	mu    sync.Mutex
	items []*Txn
	w     *bufio.Writer
	f     *os.File
	next  int
}

// OpenHistory opens a history, writing to path when it is non-empty. The file
// is appended to, so an existing history is preserved.
func OpenHistory(path string) (*History, error) {
	h := &History{}
	if path == "" {
		return h, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	h.f = f
	h.w = bufio.NewWriter(f)
	return h, nil
}

// Add stores a transaction and returns its assigned index.
func (h *History) Add(t *Txn) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	t.Index = h.next
	h.next++
	h.items = append(h.items, t)
	if h.w != nil {
		if b, err := json.Marshal(t); err == nil {
			h.w.Write(b)
			h.w.WriteByte('\n')
			h.w.Flush()
		}
	}
	return t.Index
}

// All returns a copy of the recorded transactions.
func (h *History) All() []*Txn {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*Txn, len(h.items))
	copy(out, h.items)
	return out
}

// Close flushes and closes the backing file.
func (h *History) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.w != nil {
		h.w.Flush()
	}
	if h.f != nil {
		return h.f.Close()
	}
	return nil
}

// LoadHistory reads a JSONL history file written by OpenHistory, for the
// repeater to pick a transaction out of.
func LoadHistory(path string) ([]*Txn, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	defer f.Close()
	var out []*Txn
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var t Txn
		if err := json.Unmarshal(line, &t); err != nil {
			continue // skip a malformed line rather than abandon the file
		}
		out = append(out, &t)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	return out, nil
}
