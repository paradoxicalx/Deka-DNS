package cluster

import (
	"testing"
	"time"
)

func TestHeartbeatTimeoutFollowsSettingButStaysBelowOfflineThreshold(t *testing.T) {
	m := &Manager{}
	if got := m.heartbeatTimeout(); got != defaultPeerTimeout {
		t.Fatalf("unset timeout must fall back to the default, got %v", got)
	}
	m.SetPeerTimeout(8 * time.Second)
	if got := m.heartbeatTimeout(); got != 8*time.Second {
		t.Fatalf("heartbeat must follow the configured timeout, got %v", got)
	}
	// A round waits for its slowest peer, so one dead peer must not delay the next round long
	// enough for healthy peers to pass PeerOfflineThreshold.
	m.SetPeerTimeout(30 * time.Second)
	if got := m.heartbeatTimeout(); got > PeerOfflineThreshold/3 {
		t.Fatalf("heartbeat timeout must stay within a third of the offline threshold, got %v", got)
	}
}
