package telemetry

import (
	"errors"
	"testing"
)

func TestStreamHubRefusesSubscribersBeyondItsLimit(t *testing.T) {
	hub := NewStreamHub(8)
	t.Cleanup(hub.Close)
	hub.SetMaxSubscribers(3)

	var subs []*Subscriber
	for i := 0; i < 3; i++ {
		s, err := hub.Subscribe(StreamFilter{})
		if err != nil {
			t.Fatalf("subscriber %d must be accepted: %v", i, err)
		}
		subs = append(subs, s)
	}
	if _, err := hub.Subscribe(StreamFilter{}); !errors.Is(err, ErrTooManySubscribers) {
		t.Fatalf("the fourth subscriber must be refused with ErrTooManySubscribers, got %v", err)
	}
	if hub.SubscriberCount() != 3 {
		t.Fatalf("a refused subscriber must not be registered, count=%d", hub.SubscriberCount())
	}

	// A freed slot is reusable.
	hub.Unsubscribe(subs[0])
	if _, err := hub.Subscribe(StreamFilter{}); err != nil {
		t.Fatalf("a freed slot must be reusable: %v", err)
	}
}

func TestStreamHubHasABoundedDefault(t *testing.T) {
	hub := NewStreamHub(1)
	t.Cleanup(hub.Close)
	var n int
	for i := 0; i < defaultMaxSubscribers+10; i++ {
		if _, err := hub.Subscribe(StreamFilter{}); err == nil {
			n++
		}
	}
	if n != defaultMaxSubscribers {
		t.Fatalf("default cap: accepted %d, want %d", n, defaultMaxSubscribers)
	}
}
