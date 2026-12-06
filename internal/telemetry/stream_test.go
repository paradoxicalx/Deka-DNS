package telemetry

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
)

func makeStreamEvent(domain, clientIP, subnet, qtype, rcode, action, ruleSource string) edge.QueryEvent {
	return edge.QueryEvent{
		Ts:          1700000000,
		ClientIP:    clientIP,
		SubnetGroup: subnet,
		Domain:      domain,
		QType:       qtype,
		Rcode:       rcode,
		Action:      action,
		RuleSource:  ruleSource,
		LatencyUs:   420,
		CacheHit:    false,
	}
}

func TestCompileFilterValidationAndMatching(t *testing.T) {
	t.Run("invalid client_ip errors", func(t *testing.T) {
		invalidIPs := []string{"not-an-ip", "192.168.1.0/99", "999.999.1.1", "2001:db8::/200"}
		for _, raw := range invalidIPs {
			if _, err := CompileFilter(StreamFilter{ClientIP: raw}); err == nil {
				t.Fatalf("CompileFilter(%q) expected error, got nil", raw)
			}
		}
	})

	t.Run("wildcard and literal domain matching", func(t *testing.T) {
		fWild, err := CompileFilter(StreamFilter{Domain: " *.GAMBLING.* "})
		if err != nil {
			t.Fatalf("CompileFilter wildcard failed: %v", err)
		}
		if !fWild.Match(makeStreamEvent("sub.gambling.com.", "10.0.0.1", "", "A", "NOERROR", "block", "komdigi")) {
			t.Fatal("expected *.GAMBLING.* to match sub.gambling.com.")
		}
		if !fWild.Match(makeStreamEvent("a.b.gambling.co.id", "10.0.0.1", "", "A", "NOERROR", "block", "komdigi")) {
			t.Fatal("expected *.GAMBLING.* to match multi-label a.b.gambling.co.id")
		}
		if fWild.Match(makeStreamEvent("gambling.com", "10.0.0.1", "", "A", "NOERROR", "block", "komdigi")) {
			t.Fatal("expected *.GAMBLING.* NOT to match bare gambling.com")
		}

		fQuest, err := CompileFilter(StreamFilter{Domain: "ad?.example.com"})
		if err != nil {
			t.Fatalf("CompileFilter ? failed: %v", err)
		}
		if !fQuest.Match(makeStreamEvent("ads.example.com", "10.0.0.1", "", "A", "NOERROR", "allow", "")) {
			t.Fatal("expected ad?.example.com to match ads.example.com")
		}
		if fQuest.Match(makeStreamEvent("ad12.example.com", "10.0.0.1", "", "A", "NOERROR", "allow", "")) {
			t.Fatal("expected ad?.example.com NOT to match ad12.example.com")
		}

		fSub, err := CompileFilter(StreamFilter{Domain: "Google"})
		if err != nil {
			t.Fatalf("CompileFilter literal failed: %v", err)
		}
		if !fSub.Match(makeStreamEvent("www.google.com.", "10.0.0.1", "", "A", "NOERROR", "allow", "")) {
			t.Fatal("expected literal Google to match www.google.com.")
		}
		if fSub.Match(makeStreamEvent("example.org", "10.0.0.1", "", "A", "NOERROR", "allow", "")) {
			t.Fatal("expected literal Google NOT to match example.org")
		}

		fRoot, err := CompileFilter(StreamFilter{Domain: "."})
		if err != nil {
			t.Fatalf("CompileFilter root failed: %v", err)
		}
		if !fRoot.Match(makeStreamEvent(".", "10.0.0.1", "", "NS", "NOERROR", "allow", "")) {
			t.Fatal("expected root filter '.' to match root query '.'")
		}
		if fRoot.Match(makeStreamEvent("example.com", "10.0.0.1", "", "A", "NOERROR", "allow", "")) {
			t.Fatal("expected root filter '.' NOT to match example.com")
		}
	})

	t.Run("CIDR, single IP, qtype, rcode, subnet, action, only_blocked", func(t *testing.T) {
		f, err := CompileFilter(StreamFilter{
			Domain:      "*.gambling.*",
			ClientIP:    "192.168.88.0/24",
			SubnetGroup: "pppoe-jkt",
			QType:       "aaaa",
			Rcode:       "nxdomain",
			Action:      "block_page_redirect",
			OnlyBlocked: true,
		})
		if err != nil {
			t.Fatalf("CompileFilter failed: %v", err)
		}

		match := makeStreamEvent("slot.gambling.id", "192.168.88.42", "PPPoE-JKT", "AAAA", "NXDOMAIN", "block_page_redirect", "komdigi_rpz")
		if !f.Match(match) {
			t.Fatal("expected event to match all filter criteria")
		}

		// IPv4-mapped IPv6 should also match IPv4 CIDR.
		matchMapped := makeStreamEvent("slot.gambling.id", "::ffff:192.168.88.99", "pppoe-jkt", "aaaa", "nxdomain", "block_page_redirect", "komdigi_rpz")
		if !f.Match(matchMapped) {
			t.Fatal("expected IPv4-mapped IPv6 address to match IPv4 CIDR")
		}

		// Mismatches on each dimension.
		if f.Match(makeStreamEvent("slot.gambling.id", "192.168.89.42", "pppoe-jkt", "AAAA", "NXDOMAIN", "block_page_redirect", "komdigi_rpz")) {
			t.Fatal("expected wrong CIDR IP to be rejected")
		}
		if f.Match(makeStreamEvent("slot.gambling.id", "192.168.88.42", "corp", "AAAA", "NXDOMAIN", "block_page_redirect", "komdigi_rpz")) {
			t.Fatal("expected wrong subnet_group to be rejected")
		}
		if f.Match(makeStreamEvent("slot.gambling.id", "192.168.88.42", "pppoe-jkt", "A", "NXDOMAIN", "block_page_redirect", "komdigi_rpz")) {
			t.Fatal("expected wrong qtype to be rejected")
		}
		if f.Match(makeStreamEvent("slot.gambling.id", "192.168.88.42", "pppoe-jkt", "AAAA", "NOERROR", "block_page_redirect", "komdigi_rpz")) {
			t.Fatal("expected wrong rcode to be rejected")
		}
		if f.Match(makeStreamEvent("slot.gambling.id", "192.168.88.42", "pppoe-jkt", "AAAA", "NXDOMAIN", "allow", "komdigi_rpz")) {
			t.Fatal("expected wrong action to be rejected")
		}

		fOnlyBlocked, err := CompileFilter(StreamFilter{OnlyBlocked: true})
		if err != nil {
			t.Fatalf("CompileFilter OnlyBlocked failed: %v", err)
		}
		if fOnlyBlocked.Match(makeStreamEvent("good.example.com", "10.0.0.1", "", "A", "NOERROR", "allow", "")) {
			t.Fatal("expected allowed event to be rejected when OnlyBlocked=true")
		}
		if !fOnlyBlocked.Match(makeStreamEvent("bad.example.com", "10.0.0.1", "", "A", "NOERROR", "allow", "custom_blocklist")) {
			t.Fatal("expected custom_blocklist rule_source event to match OnlyBlocked=true")
		}

		fSingleIP, err := CompileFilter(StreamFilter{ClientIP: "2001:db8::1"})
		if err != nil {
			t.Fatalf("CompileFilter single IPv6 failed: %v", err)
		}
		if !fSingleIP.Match(makeStreamEvent("example.com", "2001:db8::1", "", "AAAA", "NOERROR", "allow", "")) {
			t.Fatal("expected single IPv6 to match")
		}
		if fSingleIP.Match(makeStreamEvent("example.com", "2001:db8::2", "", "AAAA", "NOERROR", "allow", "")) {
			t.Fatal("expected different IPv6 not to match")
		}
	})
}

func TestStreamHubFilterBeforeThrottle(t *testing.T) {
	now := time.Unix(1700000000, 0)
	hub := NewStreamHub(64)
	hub.nowFn = func() time.Time { return now }
	defer hub.Close()

	sub, err := hub.Subscribe(StreamFilter{
		Domain:      "*.gambling.*",
		ClientIP:    "192.168.88.0/24",
		QType:       "A",
		Rcode:       "NXDOMAIN",
		OnlyBlocked: true,
		MaxPerSec:   10,
	})
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}

	batch := make([]edge.QueryEvent, 0, 210)
	for i := 0; i < 200; i++ {
		// Non-matching allowed traffic must be filtered BEFORE throttle & drops.
		batch = append(batch, makeStreamEvent("cdn.example.com", "10.0.0.5", "corp", "A", "NOERROR", "allow", ""))
	}
	for i := 0; i < 10; i++ {
		batch = append(batch, makeStreamEvent("vip.gambling.net", "192.168.88.50", "pppoe", "A", "NXDOMAIN", "nx_domain", "komdigi_rpz"))
	}

	hub.Publish(batch)

	received := 0
	for len(sub.C()) > 0 {
		msg := <-sub.C()
		if msg.Event.Domain != "vip.gambling.net" {
			t.Fatalf("unexpected non-matching event delivered: %+v", msg.Event)
		}
		received++
	}
	if received != 10 {
		t.Fatalf("expected all 10 matching events delivered, got %d", received)
	}
	if got := sub.Dropped(); got != 0 {
		t.Fatalf("expected 0 dropped when non-matching events precede matching events, got %d", got)
	}
}

func TestStreamHubThrottleDefaultAndCap(t *testing.T) {
	cur := time.Unix(1700000000, 0)
	var mu sync.Mutex
	hub := NewStreamHub(256)
	hub.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	defer hub.Close()

	subDefault, err := hub.Subscribe(StreamFilter{}) // default 50/s
	if err != nil {
		t.Fatalf("Subscribe default failed: %v", err)
	}
	subCapped, err := hub.Subscribe(StreamFilter{MaxPerSec: 999}) // capped at 100/s
	if err != nil {
		t.Fatalf("Subscribe capped failed: %v", err)
	}

	events := make([]edge.QueryEvent, 130)
	for i := range events {
		events[i] = makeStreamEvent("example.com", "192.168.1.10", "", "A", "NOERROR", "allow", "")
	}

	hub.Publish(events)

	if got := len(subDefault.C()); got != 50 {
		t.Fatalf("default throttle expected 50 delivered, got %d", got)
	}
	if got := subDefault.Dropped(); got != 80 {
		t.Fatalf("default throttle expected 80 dropped, got %d", got)
	}

	if got := len(subCapped.C()); got != 100 {
		t.Fatalf("capped throttle expected 100 delivered, got %d", got)
	}
	if got := subCapped.Dropped(); got != 30 {
		t.Fatalf("capped throttle expected 30 dropped, got %d", got)
	}

	// Drain both and advance to the next second -> budget resets.
	for len(subDefault.C()) > 0 {
		<-subDefault.C()
	}
	for len(subCapped.C()) > 0 {
		<-subCapped.C()
	}

	mu.Lock()
	cur = cur.Add(time.Second)
	mu.Unlock()

	hub.Publish(events[:5])
	if got := len(subDefault.C()); got != 5 {
		t.Fatalf("expected 5 delivered in new second window, got %d", got)
	}
	if got := len(subCapped.C()); got != 5 {
		t.Fatalf("expected 5 delivered in new second window, got %d", got)
	}
}

func TestStreamHubSlowConsumerDoesNotBlock(t *testing.T) {
	hub := NewStreamHub(2)
	defer hub.Close()

	slow, err := hub.Subscribe(StreamFilter{MaxPerSec: 100})
	if err != nil {
		t.Fatalf("Subscribe slow failed: %v", err)
	}
	fast, err := hub.Subscribe(StreamFilter{MaxPerSec: 100})
	if err != nil {
		t.Fatalf("Subscribe fast failed: %v", err)
	}

	events := make([]edge.QueryEvent, 10)
	for i := range events {
		events[i] = makeStreamEvent("stream.example.com", "10.1.1.1", "", "A", "NOERROR", "allow", "")
	}

	// Publish one event at a time while fast drains concurrently and slow never reads.
	// With hub bufSize=2, slow fills at 2 and drops the remaining 8 non-blockingly.
	fastGot := make([]StreamMessage, 0, 10)
	for i := 0; i < 10; i++ {
		publishDone := make(chan struct{})
		go func(ev edge.QueryEvent) {
			hub.Publish([]edge.QueryEvent{ev})
			close(publishDone)
		}(events[i])

		select {
		case <-publishDone:
		case <-time.After(time.Second):
			t.Fatalf("Publish blocked on slow consumer at event %d", i)
		}

		select {
		case msg := <-fast.C():
			fastGot = append(fastGot, msg)
		case <-time.After(time.Second):
			t.Fatalf("fast consumer stalled at event %d", i)
		}
	}

	if len(fastGot) != 10 {
		t.Fatalf("fast consumer expected 10 events, got %d", len(fastGot))
	}
	if fast.Dropped() != 0 {
		t.Fatalf("fast consumer expected 0 dropped, got %d", fast.Dropped())
	}
	if len(slow.C()) != 2 {
		t.Fatalf("slow consumer expected 2 buffered events, got %d", len(slow.C()))
	}
	if slow.Dropped() != 8 {
		t.Fatalf("slow consumer expected 8 dropped, got %d", slow.Dropped())
	}
}

func TestStreamHubUpdateFilterPauseResume(t *testing.T) {
	hub := NewStreamHub(16)
	defer hub.Close()

	sub, err := hub.Subscribe(StreamFilter{QType: "A"})
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}

	hub.Publish([]edge.QueryEvent{
		makeStreamEvent("one.example.com", "10.0.0.1", "", "A", "NOERROR", "allow", ""),
	})
	if len(sub.C()) != 1 {
		t.Fatalf("expected 1 initial event, got %d", len(sub.C()))
	}
	<-sub.C()

	// Invalid update returns error and leaves existing filter intact.
	if err := sub.UpdateFilter(StreamFilter{ClientIP: "bad-cidr/99"}); err == nil {
		t.Fatal("expected error on invalid UpdateFilter")
	}

	// Pause delivery live without disconnecting.
	if err := sub.UpdateFilter(StreamFilter{QType: "A", Paused: true}); err != nil {
		t.Fatalf("UpdateFilter pause failed: %v", err)
	}
	hub.Publish([]edge.QueryEvent{
		makeStreamEvent("paused.example.com", "10.0.0.1", "", "A", "NOERROR", "allow", ""),
	})
	if len(sub.C()) != 0 {
		t.Fatalf("expected 0 events while paused, got %d", len(sub.C()))
	}
	if sub.Dropped() != 0 {
		t.Fatalf("expected 0 dropped while paused, got %d", sub.Dropped())
	}

	// Resume with a new QType filter on the same subscriber channel.
	if err := sub.UpdateFilter(StreamFilter{QType: "AAAA", Paused: false}); err != nil {
		t.Fatalf("UpdateFilter resume failed: %v", err)
	}
	hub.Publish([]edge.QueryEvent{
		makeStreamEvent("ignored-a.example.com", "10.0.0.1", "", "A", "NOERROR", "allow", ""),
		makeStreamEvent("resumed-aaaa.example.com", "10.0.0.1", "", "AAAA", "NOERROR", "allow", ""),
	})
	if len(sub.C()) != 1 {
		t.Fatalf("expected 1 resumed AAAA event, got %d", len(sub.C()))
	}
	msg := <-sub.C()
	if msg.Event.Domain != "resumed-aaaa.example.com" {
		t.Fatalf("unexpected resumed event domain: %q", msg.Event.Domain)
	}
}

func TestStreamHubConcurrencyAndPipelineIntegration(t *testing.T) {
	hub := NewStreamHub(32)

	// Verify *StreamHub satisfies EventPublisher and works inside Pipeline.
	provider := &mockEdgeTelemetryProvider{}
	provider.Enqueue(edge.DrainTelemetryResponse{
		Events: []edge.QueryEvent{
			makeStreamEvent("blocked.gambling.com", "192.168.88.10", "pppoe", "A", "NXDOMAIN", "block", "komdigi_rpz"),
			makeStreamEvent("ok.example.com", "192.168.88.10", "pppoe", "A", "NOERROR", "allow", ""),
		},
	})

	sub, err := hub.Subscribe(StreamFilter{OnlyBlocked: true})
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}

	p := NewPipeline(provider, nil, nil, hub, 100, time.Second)
	n, _, err := p.DrainOnce(context.Background())
	if err != nil {
		t.Fatalf("DrainOnce failed: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 drained events, got %d", n)
	}
	if len(sub.C()) != 1 {
		t.Fatalf("expected 1 blocked event pushed through Pipeline->StreamHub, got %d", len(sub.C()))
	}
	msg := <-sub.C()
	if msg.Event.Domain != "blocked.gambling.com" {
		t.Fatalf("unexpected domain from pipeline: %q", msg.Event.Domain)
	}

	// Concurrent Subscribe / UpdateFilter / Publish / Unsubscribe / Close must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				s, err := hub.Subscribe(StreamFilter{MaxPerSec: 100})
				if err != nil {
					return
				}
				_ = s.UpdateFilter(StreamFilter{QType: "A", MaxPerSec: 50})
				hub.Publish([]edge.QueryEvent{
					makeStreamEvent("race.example.com", "10.0.0.1", "", "A", "NOERROR", "allow", ""),
				})
				s.Close()
				s.Close() // idempotent close
			}
		}()
	}

	time.Sleep(5 * time.Millisecond)
	hub.Close()
	wg.Wait()

	if _, err := hub.Subscribe(StreamFilter{}); err == nil {
		t.Fatal("expected Subscribe on closed StreamHub to return error")
	}
}

func TestStreamHubCrossHubUnsubscribeNoopAndDroppedReporting(t *testing.T) {
	hub1 := NewStreamHub(2)
	hub2 := NewStreamHub(2)
	defer hub1.Close()
	defer hub2.Close()

	sub1, err := hub1.Subscribe(StreamFilter{MaxPerSec: 1})
	if err != nil {
		t.Fatalf("Subscribe hub1 failed: %v", err)
	}

	// Unsubscribing sub1 from hub2 must be a no-op (must NOT remove or close sub1).
	hub2.Unsubscribe(sub1)
	if hub1.SubscriberCount() != 1 {
		t.Fatalf("expected hub1 SubscriberCount=1 after cross-hub Unsubscribe, got %d", hub1.SubscriberCount())
	}

	// Verify UTF-8 glob pattern matching also works cleanly with compiled runes.
	fUTF8, err := CompileFilter(StreamFilter{Domain: "café?.test"})
	if err != nil {
		t.Fatalf("CompileFilter UTF-8 failed: %v", err)
	}
	if !fUTF8.Match(makeStreamEvent("café1.test", "10.0.0.1", "", "A", "NOERROR", "allow", "")) {
		t.Fatal("expected UTF-8 glob to match café1.test")
	}

	// Publish 3 events with MaxPerSec=1: event 1 delivered (Dropped=0), events 2 & 3 dropped (Dropped=2).
	now := time.Unix(1700000000, 0)
	hub1.nowFn = func() time.Time { return now }
	hub1.Publish([]edge.QueryEvent{
		makeStreamEvent("one.test", "10.0.0.1", "", "A", "NOERROR", "allow", ""),
		makeStreamEvent("two.test", "10.0.0.1", "", "A", "NOERROR", "allow", ""),
		makeStreamEvent("three.test", "10.0.0.1", "", "A", "NOERROR", "allow", ""),
	})

	msg1 := <-sub1.C()
	if msg1.Event.Domain != "one.test" || msg1.Dropped != 0 {
		t.Fatalf("expected msg1=(one.test, dropped=0), got %+v", msg1)
	}

	// Next second window delivers event 4 carrying cumulative Dropped=2 in StreamMessage.Dropped.
	now = now.Add(time.Second)
	hub1.Publish([]edge.QueryEvent{
		makeStreamEvent("four.test", "10.0.0.1", "", "A", "NOERROR", "allow", ""),
	})
	msg2 := <-sub1.C()
	if msg2.Event.Domain != "four.test" || msg2.Dropped != 2 {
		t.Fatalf("expected msg2=(four.test, dropped=2), got %+v", msg2)
	}
}
