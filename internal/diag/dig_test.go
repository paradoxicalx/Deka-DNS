package diag

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func startMockDNSServer(t *testing.T, handler dns.Handler) (udpAddr string, tcpAddr string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = pc.Close()
		t.Fatalf("listen tcp: %v", err)
	}

	udpSrv := &dns.Server{PacketConn: pc, Handler: handler}
	tcpSrv := &dns.Server{Listener: ln, Handler: handler}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})
	return pc.LocalAddr().String(), ln.Addr().String()
}

func TestRunDigUDPAndTCP(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc("deka.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Authoritative = true

		q := r.Question[0]
		switch {
		case q.Name == "app.deka.test." && q.Qtype == dns.TypeA:
			resp.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP("103.180.196.169"),
				},
			}
		case q.Name == "nx.deka.test.":
			resp.Rcode = dns.RcodeNameError
			resp.Ns = []dns.RR{
				&dns.SOA{
					Hdr:     dns.RR_Header{Name: "deka.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
					Ns:      "ns1.deka.test.",
					Mbox:    "noc.deka.test.",
					Serial:  2026120501,
					Refresh: 3600,
					Retry:   600,
					Expire:  604800,
					Minttl:  300,
				},
			}
		}
		_ = w.WriteMsg(resp)
	})

	udpAddr, tcpAddr := startMockDNSServer(t, mux)
	ctx := context.Background()

	for _, useTCP := range []bool{false, true} {
		addr := udpAddr
		if useTCP {
			addr = tcpAddr
		}
		res := RunDig(ctx, "ns1", addr, DigRequest{
			Domain: "app.deka.test",
			QType:  "a",
			UseTCP: useTCP,
		}, 2*time.Second)

		if res.Error != "" {
			t.Fatalf("UseTCP=%v unexpected error: %s", useTCP, res.Error)
		}
		if res.NodeID != "ns1" || res.Server != addr || res.Domain != "app.deka.test." || res.QType != "A" {
			t.Fatalf("unexpected DigResult metadata: %+v", res)
		}
		if res.Rcode != "NOERROR" || !res.Authoritative {
			t.Fatalf("expected NOERROR + Authoritative, got rcode=%s auth=%v", res.Rcode, res.Authoritative)
		}
		if len(res.Answers) != 1 {
			t.Fatalf("expected 1 answer, got %+v", res.Answers)
		}
		ans := res.Answers[0]
		if ans.Name != "app.deka.test." || ans.Type != "A" || ans.TTL != 120 || ans.Value != "103.180.196.169" {
			t.Fatalf("unexpected answer record: %+v", ans)
		}
	}

	// Verify NXDOMAIN + Authorities formatting.
	nxRes := RunDig(ctx, "ns1", udpAddr, DigRequest{Domain: "nx.deka.test.", QType: "A"}, 2*time.Second)
	if nxRes.Error != "" || nxRes.Rcode != "NXDOMAIN" || len(nxRes.Authorities) != 1 {
		t.Fatalf("unexpected NXDOMAIN result: %+v", nxRes)
	}
	if nxRes.Authorities[0].Type != "SOA" || !strings.Contains(nxRes.Authorities[0].Value, "ns1.deka.test.") {
		t.Fatalf("unexpected SOA authority record: %+v", nxRes.Authorities[0])
	}
}

func TestRunDigTimeoutAndInvalidInput(t *testing.T) {
	// Silent UDP listener to force a clean timeout.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	res := RunDig(context.Background(), "ns3", pc.LocalAddr().String(), DigRequest{
		Domain: "timeout.deka.test",
		QType:  "A",
	}, 80*time.Millisecond)
	if res.Error == "" {
		t.Fatal("expected timeout error from silent UDP socket")
	}
	if res.NodeID != "ns3" || len(res.Answers) != 0 {
		t.Fatalf("unexpected timeout DigResult: %+v", res)
	}

	badType := RunDig(context.Background(), "ns1", pc.LocalAddr().String(), DigRequest{
		Domain: "example.com",
		QType:  "NOTATYPE",
	}, time.Second)
	if badType.Error == "" {
		t.Fatal("expected error for invalid qtype")
	}

	emptyDom := RunDig(context.Background(), "ns1", pc.LocalAddr().String(), DigRequest{
		Domain: "   ",
		QType:  "A",
	}, time.Second)
	if emptyDom.Error == "" {
		t.Fatal("expected error for empty domain")
	}

	emptySrv := RunDig(context.Background(), "ns1", "   ", DigRequest{
		Domain: "example.com",
		QType:  "A",
	}, time.Second)
	if emptySrv.Error == "" {
		t.Fatal("expected error for empty serverAddr")
	}
}
