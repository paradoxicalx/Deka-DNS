package rpz

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestRPZScaleLimitsForProductionFeed(t *testing.T) {
	if maxXFRRecords != 35_000_000 {
		t.Fatalf("maxXFRRecords = %d, want 35000000", maxXFRRecords)
	}
	if maxUncompressedBundleSize != 2*1024*1024*1024 {
		t.Fatalf("maxUncompressedBundleSize = %d, want %d", maxUncompressedBundleSize, 2*1024*1024*1024)
	}
	if maxCompressedBundleSize != 512*1024*1024 {
		t.Fatalf("maxCompressedBundleSize = %d, want %d", maxCompressedBundleSize, 512*1024*1024)
	}
	if defaultXFRDialTimeout != 15*time.Second {
		t.Fatalf("defaultXFRDialTimeout = %v, want 15s", defaultXFRDialTimeout)
	}
	if defaultXFRReadTimeout != 30*time.Second {
		t.Fatalf("defaultXFRReadTimeout = %v, want 30s", defaultXFRReadTimeout)
	}
	if defaultXFRMaxDuration != 10*time.Minute {
		t.Fatalf("defaultXFRMaxDuration = %v, want 10m", defaultXFRMaxDuration)
	}
}

func startCustomXFRServer(t *testing.T, onXFR func(dns.ResponseWriter, *dns.Msg, uint32)) (string, uint32) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		t.Fatalf("listen tcp: %v", err)
	}

	const zone = "trustpositifkominfo."
	var serial uint32 = 200

	mux := dns.NewServeMux()
	mux.HandleFunc(zone, func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			return
		}
		q := r.Question[0]
		if q.Qtype == dns.TypeSOA {
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.Authoritative = true
			resp.Answer = []dns.RR{makeSOA(serial)}
			_ = w.WriteMsg(resp)
			return
		}
		if q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
			onXFR(w, r, serial)
			return
		}
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeRefused)
		_ = w.WriteMsg(resp)
	})

	udpReady := make(chan struct{})
	tcpReady := make(chan struct{})
	udpSrv := &dns.Server{PacketConn: pc, Handler: mux, NotifyStartedFunc: func() { close(udpReady) }}
	tcpSrv := &dns.Server{Listener: ln, Handler: mux, NotifyStartedFunc: func() { close(tcpReady) }}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	<-udpReady
	<-tcpReady
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})
	return addr, serial
}

func TestStreamingAXFRMultiEnvelopeWildcardDeduplication(t *testing.T) {
	const totalDomains = 120
	addr, serial := startCustomXFRServer(t, func(w dns.ResponseWriter, r *dns.Msg, ser uint32) {
		ch := make(chan *dns.Envelope)
		tr := new(dns.Transfer)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = tr.Out(w, r, ch)
		}()

		ch <- &dns.Envelope{RR: []dns.RR{makeSOA(ser)}}
		// Send paired root + wildcard triggers across multiple envelopes plus an rpz-passthru record.
		for i := 0; i < totalDomains; i += 25 {
			var batch []dns.RR
			if i == 0 {
				batch = append(batch, makeCNAME("*.reddit.com.trustpositifkominfo.", "rpz-passthru."))
			}
			end := min(i+25, totalDomains)
			for j := i; j < end; j++ {
				dom := fmt.Sprintf("pair-%04d.test.trustpositifkominfo.", j)
				wild := "*." + dom
				batch = append(batch, makeCNAME(dom, "."), makeCNAME(wild, "."))
			}
			ch <- &dns.Envelope{RR: batch}
		}
		ch <- &dns.Envelope{RR: []dns.RR{makeSOA(ser)}}
		close(ch)
		wg.Wait()
	})

	k, _, _ := guardSyncer(t)
	res, err := k.SyncOnce(context.Background(), guardConfig(addr))
	if err != nil {
		t.Fatalf("SyncOnce failed: %v", err)
	}
	if res.Serial != serial || res.TransferMode != "axfr" || res.DomainCount != totalDomains {
		t.Fatalf("unexpected SyncResult: %+v (want serial=%d mode=axfr domains=%d)", res, serial, totalDomains)
	}

	domains, loadedSerial, err := k.LoadDomains(DefaultKomdigiZone)
	if err != nil {
		t.Fatalf("LoadDomains failed: %v", err)
	}
	if loadedSerial != serial || len(domains) != totalDomains {
		t.Fatalf("loaded (%d domains, serial=%d), want (%d, %d)", len(domains), loadedSerial, totalDomains, serial)
	}
	for _, d := range domains {
		if strings.Contains(d, "reddit") {
			t.Fatalf("rpz-passthru entry leaked into domain list: %q", d)
		}
	}
}

func TestStreamingIXFRMultiDeltaEnvelopesAndMidStreamLimit(t *testing.T) {
	// First test direct streaming accumulator on multi-delta IXFR chunks.
	t.Run("multi_delta_stream", func(t *testing.T) {
		acc := newXFRAccumulator(DefaultKomdigiZone, true, 100, []string{"a.test", "c.test", "keep.test"})
		stream := []dns.RR{
			makeSOA(102),
			makeSOA(100),
			makeCNAME("a.test.trustpositifkominfo.", "."),
			makeSOA(101),
			makeCNAME("b.test.trustpositifkominfo.", "."),
			makeCNAME("*.b.test.trustpositifkominfo.", "."),
			makeSOA(101),
			makeCNAME("c.test.trustpositifkominfo.", "."),
			makeSOA(102),
			makeCNAME("d.test.trustpositifkominfo.", "."),
			makeSOA(102),
		}
		for _, rr := range stream {
			if err := acc.add(rr); err != nil {
				t.Fatalf("acc.add(%v) failed: %v", rr, err)
			}
		}
		got, serial, mode, err := acc.finish()
		if err != nil {
			t.Fatalf("acc.finish failed: %v", err)
		}
		want := []string{"b.test", "d.test", "keep.test"}
		if serial != 102 || mode != "ixfr" || !reflect.DeepEqual(got, want) {
			t.Fatalf("got (%v, %d, %q), want (%v, 102, %q)", got, serial, mode, want, "ixfr")
		}
	})

	// Next verify mid-stream record limit aborts immediately without buffering the rest.
	t.Run("mid_stream_record_limit", func(t *testing.T) {
		old := maxXFRRecords
		maxXFRRecords = 10
		t.Cleanup(func() { maxXFRRecords = old })

		acc := newXFRAccumulator(DefaultKomdigiZone, false, 0, nil)
		if err := acc.add(makeSOA(100)); err != nil {
			t.Fatalf("opening SOA failed: %v", err)
		}
		for i := 0; i < 9; i++ {
			if err := acc.add(makeCNAME(fmt.Sprintf("d%02d.test.trustpositifkominfo.", i), ".")); err != nil {
				t.Fatalf("record %d failed unexpectedly: %v", i, err)
			}
		}
		err := acc.add(makeCNAME("overflow.test.trustpositifkominfo.", "."))
		if err == nil || !strings.Contains(err.Error(), "record limit") {
			t.Fatalf("expected record limit error on 11th record, got %v", err)
		}
	})
}
