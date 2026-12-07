package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/miekg/dns"
)

func startTestDNSServer(t *testing.T, srv *zoneServer) (string, func()) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		t.Fatalf("listen tcp %s: %v", addr, err)
	}

	handler := srv.dnsHandler()
	udpSrv := &dns.Server{PacketConn: pc, Handler: handler}
	tcpSrv := &dns.Server{Listener: ln, Handler: handler}

	udpReady := make(chan struct{})
	tcpReady := make(chan struct{})
	udpSrv.NotifyStartedFunc = func() { close(udpReady) }
	tcpSrv.NotifyStartedFunc = func() { close(tcpReady) }

	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()

	<-udpReady
	<-tcpReady

	return addr, func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	}
}

func doAXFR(t *testing.T, addr, zoneFQDN string) []dns.RR {
	t.Helper()
	tr := &dns.Transfer{DialTimeout: 3 * time.Second, ReadTimeout: 3 * time.Second}
	q := new(dns.Msg)
	q.SetAxfr(zoneFQDN)

	ch, err := tr.In(q, addr)
	if err != nil {
		t.Fatalf("axfr In: %v", err)
	}
	var out []dns.RR
	for env := range ch {
		if env.Error != nil {
			t.Fatalf("axfr env error: %v", env.Error)
		}
		out = append(out, env.RR...)
	}
	return out
}

func doIXFR(t *testing.T, addr, zoneFQDN string, clientSerial uint32) []dns.RR {
	t.Helper()
	tr := &dns.Transfer{DialTimeout: 3 * time.Second, ReadTimeout: 3 * time.Second}
	q := new(dns.Msg)
	q.SetIxfr(zoneFQDN, clientSerial, "ns1.trustpositifkominfo.", "hostmaster.trustpositifkominfo.")

	ch, err := tr.In(q, addr)
	if err != nil {
		t.Fatalf("ixfr In: %v", err)
	}
	var out []dns.RR
	for env := range ch {
		if env.Error != nil {
			t.Fatalf("ixfr env error: %v", env.Error)
		}
		out = append(out, env.RR...)
	}
	return out
}

func extractCNAMEOwners(rrs []dns.RR, zoneFQDN string) []string {
	var out []string
	for _, rr := range rrs {
		cname, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		owner := strings.TrimSuffix(strings.ToLower(cname.Hdr.Name), "."+strings.ToLower(zoneFQDN))
		out = append(out, owner)
	}
	slices.Sort(out)
	return out
}

func TestMockKomdigi_SOA_AXFR_Bump_IXFR_And_Fallback(t *testing.T) {
	srv := newZoneServer("trustpositifkominfo", 2026120501, []string{
		"judi-online.test",
		"slot-gacor.test",
		"phishing.test",
	})
	dnsAddr, stopDNS := startTestDNSServer(t, srv)
	defer stopDNS()

	httpSrv := httptest.NewServer(srv.httpHandler())
	defer httpSrv.Close()

	zoneFQDN := "trustpositifkominfo."

	// 1. SOA query over UDP returns current serial.
	c := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	soaReq := new(dns.Msg)
	soaReq.SetQuestion(zoneFQDN, dns.TypeSOA)
	soaResp, _, err := c.Exchange(soaReq, dnsAddr)
	if err != nil {
		t.Fatalf("SOA query failed: %v", err)
	}
	if soaResp.Rcode != dns.RcodeSuccess || len(soaResp.Answer) != 1 {
		t.Fatalf("unexpected SOA response: rcode=%d answers=%d", soaResp.Rcode, len(soaResp.Answer))
	}
	soaRR, ok := soaResp.Answer[0].(*dns.SOA)
	if !ok || soaRR.Serial != 2026120501 {
		t.Fatalf("expected SOA serial 2026120501, got %+v", soaResp.Answer[0])
	}

	// 2. Initial AXFR returns [SOA(2026120501), 3 CNAMEs, SOA(2026120501)].
	axfrRRs := doAXFR(t, dnsAddr, zoneFQDN)
	if len(axfrRRs) != 5 {
		t.Fatalf("expected 5 AXFR RRs, got %d", len(axfrRRs))
	}
	if s0, ok := axfrRRs[0].(*dns.SOA); !ok || s0.Serial != 2026120501 {
		t.Fatalf("unexpected opening AXFR SOA: %+v", axfrRRs[0])
	}
	if sLast, ok := axfrRRs[len(axfrRRs)-1].(*dns.SOA); !ok || sLast.Serial != 2026120501 {
		t.Fatalf("unexpected closing AXFR SOA: %+v", axfrRRs[len(axfrRRs)-1])
	}
	gotDomains := extractCNAMEOwners(axfrRRs, zoneFQDN)
	wantInitial := []string{"judi-online.test", "phishing.test", "slot-gacor.test"}
	if !slices.Equal(gotDomains, wantInitial) {
		t.Fatalf("AXFR domains mismatch: got %v, want %v", gotDomains, wantInitial)
	}

	// 3. Same-serial IXFR returns 2-RR noop [SOA(cur), SOA(cur)].
	noopRRs := doIXFR(t, dnsAddr, zoneFQDN, 2026120501)
	if len(noopRRs) != 2 {
		t.Fatalf("expected 2-RR noop IXFR, got %d RRs", len(noopRRs))
	}
	if s0, ok := noopRRs[0].(*dns.SOA); !ok || s0.Serial != 2026120501 {
		t.Fatalf("unexpected noop opening SOA: %+v", noopRRs[0])
	}
	if s1, ok := noopRRs[1].(*dns.SOA); !ok || s1.Serial != 2026120501 {
		t.Fatalf("unexpected noop closing SOA: %+v", noopRRs[1])
	}

	// 4. POST /bump increments serial and records delta.
	bumpBody, _ := json.Marshal(bumpRequest{
		Add:    []string{"malware-new.test", "togel-demo.test"},
		Remove: []string{"phishing.test"},
	})
	resp, err := http.Post(httpSrv.URL+"/bump", "application/json", bytes.NewReader(bumpBody))
	if err != nil {
		t.Fatalf("POST /bump failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /bump status = %d", resp.StatusCode)
	}
	var st statusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode /bump response: %v", err)
	}
	if st.Serial != 2026120502 || st.DomainCount != 4 {
		t.Fatalf("unexpected status after first bump: %+v", st)
	}

	// Second bump so we also verify multi-step IXFR deltas (2026120501 -> 2026120502 -> 2026120503).
	bumpBody2, _ := json.Marshal(bumpRequest{
		Add: []string{"scam-vip.test"},
	})
	resp2, err := http.Post(httpSrv.URL+"/bump", "application/json", bytes.NewReader(bumpBody2))
	if err != nil {
		t.Fatalf("second POST /bump failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second POST /bump status = %d", resp2.StatusCode)
	}

	// 5. Incremental IXFR from 2026120501 -> 2026120503 emits RFC 1995 delta sequence.
	ixfrRRs := doIXFR(t, dnsAddr, zoneFQDN, 2026120501)
	if len(ixfrRRs) < 6 {
		t.Fatalf("expected incremental IXFR with >=6 RRs, got %d", len(ixfrRRs))
	}
	openSOA, ok1 := ixfrRRs[0].(*dns.SOA)
	delSOA1, ok2 := ixfrRRs[1].(*dns.SOA)
	closeSOA, ok3 := ixfrRRs[len(ixfrRRs)-1].(*dns.SOA)
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("IXFR bounding/delta SOAs missing")
	}
	if openSOA.Serial != 2026120503 || closeSOA.Serial != 2026120503 {
		t.Fatalf("expected outer IXFR SOA serial 2026120503, got open=%d close=%d", openSOA.Serial, closeSOA.Serial)
	}
	if delSOA1.Serial != 2026120501 {
		t.Fatalf("expected first delete SOA serial 2026120501, got %d", delSOA1.Serial)
	}

	// Replay IXFR deltas against initial domain set to verify exact convergence.
	active := map[string]struct{}{
		"judi-online.test": {},
		"slot-gacor.test":  {},
		"phishing.test":    {},
	}
	i := 1
	end := len(ixfrRRs) - 1
	for i < end {
		// delete SOA
		if _, ok := ixfrRRs[i].(*dns.SOA); !ok {
			t.Fatalf("expected delete SOA at %d", i)
		}
		i++
		for i < end {
			if _, isSOA := ixfrRRs[i].(*dns.SOA); isSOA {
				break
			}
			dom := strings.TrimSuffix(strings.ToLower(ixfrRRs[i].Header().Name), "."+strings.ToLower(zoneFQDN))
			delete(active, dom)
			i++
		}
		// add SOA
		if i >= end {
			t.Fatalf("missing add SOA at %d", i)
		}
		if _, ok := ixfrRRs[i].(*dns.SOA); !ok {
			t.Fatalf("expected add SOA at %d", i)
		}
		i++
		for i < end {
			if _, isSOA := ixfrRRs[i].(*dns.SOA); isSOA {
				break
			}
			dom := strings.TrimSuffix(strings.ToLower(ixfrRRs[i].Header().Name), "."+strings.ToLower(zoneFQDN))
			active[dom] = struct{}{}
			i++
		}
	}
	var converged []string
	for d := range active {
		converged = append(converged, d)
	}
	slices.Sort(converged)
	wantFinal := []string{"judi-online.test", "malware-new.test", "scam-vip.test", "slot-gacor.test", "togel-demo.test"}
	if !slices.Equal(converged, wantFinal) {
		t.Fatalf("IXFR converged domains mismatch: got %v, want %v", converged, wantFinal)
	}

	// 6. Unknown client serial falls back cleanly to full AXFR.
	fallbackRRs := doIXFR(t, dnsAddr, zoneFQDN, 1999010101)
	if len(fallbackRRs) != 7 {
		t.Fatalf("expected 7 RRs (2 SOAs + 5 CNAMEs) on unknown-serial AXFR fallback, got %d", len(fallbackRRs))
	}
	if _, isCNAME := fallbackRRs[1].(*dns.CNAME); !isCNAME {
		t.Fatalf("expected CNAME at index 1 on AXFR fallback, got %T", fallbackRRs[1])
	}
	gotFallback := extractCNAMEOwners(fallbackRRs, zoneFQDN)
	if !slices.Equal(gotFallback, wantFinal) {
		t.Fatalf("AXFR fallback domains mismatch: got %v, want %v", gotFallback, wantFinal)
	}

	// 7. GET /status reflects current state.
	getResp, err := http.Get(httpSrv.URL + "/status")
	if err != nil {
		t.Fatalf("GET /status failed: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /status code = %d", getResp.StatusCode)
	}
	var curStatus statusResponse
	if err := json.NewDecoder(getResp.Body).Decode(&curStatus); err != nil {
		t.Fatalf("decode /status: %v", err)
	}
	if curStatus.Zone != "trustpositifkominfo" || curStatus.Serial != 2026120503 || !slices.Equal(curStatus.Domains, wantFinal) {
		t.Fatalf("unexpected /status payload: %+v", curStatus)
	}
}

func TestMockKomdigi_InteropWithKomdigiSyncer(t *testing.T) {
	srv := newZoneServer("trustpositifkominfo", 2026120501, []string{
		"judi-online.test",
		"slot-gacor.test",
	})
	dnsAddr, stopDNS := startTestDNSServer(t, srv)
	defer stopDNS()

	httpSrv := httptest.NewServer(srv.httpHandler())
	defer httpSrv.Close()

	syncer := rpz.NewKomdigiSyncer(t.TempDir(), "lab-ns1", nil)
	cfg := rpz.KomdigiConfig{
		Enabled:             true,
		Zone:                "trustpositifkominfo",
		PrimaryServers:      []string{dnsAddr},
		PollIntervalSeconds: 60,
		Mode:                rpz.ModeDirectPull,
	}

	// Initial pull must use AXFR.
	res1, err := syncer.SyncOnce(t.Context(), cfg)
	if err != nil {
		t.Fatalf("initial SyncOnce: %v", err)
	}
	if res1.TransferMode != "axfr" || res1.Serial != 2026120501 || res1.DomainCount != 2 {
		t.Fatalf("unexpected initial sync result: %+v", res1)
	}

	// Second pull at same serial must noop.
	res2, err := syncer.SyncOnce(t.Context(), cfg)
	if err != nil {
		t.Fatalf("noop SyncOnce: %v", err)
	}
	if res2.TransferMode != "noop" || res2.Changed {
		t.Fatalf("expected noop sync result, got %+v", res2)
	}

	// Bump via HTTP API and pull again -> must use IXFR.
	body, _ := json.Marshal(bumpRequest{
		Add:    []string{"phishing-bank.test"},
		Remove: []string{"slot-gacor.test"},
	})
	resp, err := http.Post(httpSrv.URL+"/bump", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /bump: %v", err)
	}
	resp.Body.Close()

	res3, err := syncer.SyncOnce(t.Context(), cfg)
	if err != nil {
		t.Fatalf("incremental SyncOnce: %v", err)
	}
	if res3.TransferMode != "ixfr" || res3.Serial != 2026120502 || res3.DomainCount != 2 || !res3.Changed {
		t.Fatalf("unexpected incremental sync result: %+v", res3)
	}

	doms, serial, err := syncer.LoadDomains("trustpositifkominfo")
	if err != nil {
		t.Fatalf("LoadDomains: %v", err)
	}
	if serial != 2026120502 || !slices.Equal(doms, []string{"judi-online.test", "phishing-bank.test"}) {
		t.Fatalf("unexpected converged domains: serial=%d doms=%v", serial, doms)
	}
}
