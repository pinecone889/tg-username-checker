package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

const sseSubscriberBuffer = 256

// SSEHub fans out server-sent events to connected HTTP clients without blocking callers.
type SSEHub struct {
	mu      sync.RWMutex
	clients map[chan []byte]struct{}
}

// NewSSEHub creates an empty SSE broadcast hub.
func NewSSEHub() *SSEHub {
	return &SSEHub{
		clients: make(map[chan []byte]struct{}),
	}
}

// Subscribe registers a client channel and returns an idempotent unsubscribe function.
func (h *SSEHub) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, sseSubscriberBuffer)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			h.mu.Lock()
			if _, ok := h.clients[ch]; ok {
				delete(h.clients, ch)
				close(ch)
			}
			h.mu.Unlock()
		})
	}
	return ch, unsubscribe
}

// SubscriberCount returns the number of currently connected SSE clients.
func (h *SSEHub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// Broadcast serializes payload once and sends it non-blockingly to all subscribers.
// Slow subscribers drop events instead of stalling the scanner engine.
func (h *SSEHub) Broadcast(event string, payload any) {
	msg, err := FormatSSE(event, payload)
	if err != nil {
		return
	}

	h.mu.RLock()
	defer h.mu.RUnlock()
	for ch := range h.clients {
		select {
		case ch <- msg:
		default:
			// Drop event for slow reader to protect scanner throughput.
		}
	}
}

// Close disconnects all active SSE subscribers.
func (h *SSEHub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients {
		delete(h.clients, ch)
		close(ch)
	}
}

// FormatSSE encodes a named event and JSON payload as an SSE frame.
func FormatSSE(event string, payload any) ([]byte, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	cleanEvent := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, event)
	if cleanEvent == "" {
		return []byte(fmt.Sprintf("data: %s\n\n", data)), nil
	}
	return []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", cleanEvent, data)), nil
}

// WriteSSE writes a single named SSE frame and flushes it immediately.
func WriteSSE(w http.ResponseWriter, flusher http.Flusher, event string, payload any) error {
	frame, err := FormatSSE(event, payload)
	if err != nil {
		return err
	}
	if _, err := w.Write(frame); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}
