package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultZone       = "trustpositifkominfo"
	defaultDNSListen  = ":53"
	defaultHTTPListen = ":8080"
	defaultSerial     = 2026120501
	maxDeltaHistory   = 256
	xfrChunkSize      = 500
)

var defaultSeedDomains = []string{
	"judi-online.test",
	"slot-gacor.test",
	"phishing-bank.test",
	"malware-drop.test",
	"scam-promo.test",
}

type bumpRequest struct {
	Add    []string `json:"add"`
	Remove []string `json:"remove"`
}

type statusResponse struct {
	Zone        string   `json:"zone"`
	Serial      uint32   `json:"serial"`
	DomainCount int      `json:"domain_count"`
	Domains     []string `json:"domains"`
}

type ixfrDelta struct {
	oldSerial uint32
	newSerial uint32
	added     []string
	removed   []string
}

type zoneServer struct {
	mu       sync.RWMutex
	zone     string
	zoneFQDN string
	mname    string
	rname    string
	serial   uint32
	domains  map[string]struct{}
	history  []ixfrDelta
}

func newZoneServer(zone string, initialSerial uint32, initialDomains []string) *zoneServer {
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if cleanZone == "" {
		cleanZone = defaultZone
	}
	zoneFQDN := dns.Fqdn(cleanZone)
	if initialSerial == 0 {
		initialSerial = defaultSerial
	}

	domSet := make(map[string]struct{}, len(initialDomains))
	for _, raw := range initialDomains {
		if norm := normalizeDomain(raw); norm != "" {
			domSet[norm] = struct{}{}
		}
	}

	return &zoneServer{
		zone:     cleanZone,
		zoneFQDN: zoneFQDN,
		mname:    "ns1." + zoneFQDN,
		rname:    "hostmaster." + zoneFQDN,
		serial:   initialSerial,
		domains:  domSet,
	}
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	if d == "" || strings.ContainsAny(d, " \t\r\n") {
		return ""
	}
	return d
}

func (s *zoneServer) makeSOA(serial uint32) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.RR_Header{
			Name:   s.zoneFQDN,
			Rrtype: dns.TypeSOA,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		Ns:      s.mname,
		Mbox:    s.rname,
		Serial:  serial,
		Refresh: 300,
		Retry:   60,
		Expire:  86400,
		Minttl:  60,
	}
}

func (s *zoneServer) makeCNAME(domain string) *dns.CNAME {
	return &dns.CNAME{
		Hdr: dns.RR_Header{
			Name:   domain + "." + s.zoneFQDN,
			Rrtype: dns.TypeCNAME,
			Class:  dns.ClassINET,
			Ttl:    60,
		},
		Target: ".",
	}
}

func (s *zoneServer) sortedDomainsLocked() []string {
	out := make([]string, 0, len(s.domains))
	for d := range s.domains {
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}

func (s *zoneServer) status() statusResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()
	doms := s.sortedDomainsLocked()
	return statusResponse{
		Zone:        s.zone,
		Serial:      s.serial,
		DomainCount: len(doms),
		Domains:     doms,
	}
}

func (s *zoneServer) bump(req bumpRequest) statusResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	oldSerial := s.serial
	newSerial := oldSerial + 1

	var added, removed []string
	addedSeen := make(map[string]struct{})
	removedSeen := make(map[string]struct{})

	for _, raw := range req.Remove {
		dom := normalizeDomain(raw)
		if dom == "" {
			continue
		}
		if _, exists := s.domains[dom]; exists {
			delete(s.domains, dom)
			if _, seen := removedSeen[dom]; !seen {
				removedSeen[dom] = struct{}{}
				removed = append(removed, dom)
			}
		}
	}

	for _, raw := range req.Add {
		dom := normalizeDomain(raw)
		if dom == "" {
			continue
		}
		if _, exists := s.domains[dom]; !exists {
			s.domains[dom] = struct{}{}
			if _, seen := addedSeen[dom]; !seen {
				addedSeen[dom] = struct{}{}
				added = append(added, dom)
			}
		}
	}

	slices.Sort(added)
	slices.Sort(removed)

	s.serial = newSerial
	s.history = append(s.history, ixfrDelta{
		oldSerial: oldSerial,
		newSerial: newSerial,
		added:     added,
		removed:   removed,
	})
	if len(s.history) > maxDeltaHistory {
		s.history = slices.Clone(s.history[len(s.history)-maxDeltaHistory:])
	}

	doms := s.sortedDomainsLocked()
	return statusResponse{
		Zone:        s.zone,
		Serial:      s.serial,
		DomainCount: len(doms),
		Domains:     doms,
	}
}

func (s *zoneServer) buildAXFRRecordsLocked() []dns.RR {
	doms := s.sortedDomainsLocked()
	soa := s.makeSOA(s.serial)
	rrs := make([]dns.RR, 0, len(doms)+2)
	rrs = append(rrs, soa)
	for _, dom := range doms {
		rrs = append(rrs, s.makeCNAME(dom))
	}
	rrs = append(rrs, soa)
	return rrs
}

func (s *zoneServer) buildIXFRRecords(clientSerial uint32, hasClientSerial bool) []dns.RR {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if !hasClientSerial {
		return s.buildAXFRRecordsLocked()
	}

	if clientSerial == s.serial {
		soa := s.makeSOA(s.serial)
		return []dns.RR{soa, soa}
	}

	startIdx := -1
	for i, d := range s.history {
		if d.oldSerial == clientSerial {
			startIdx = i
			break
		}
	}
	if startIdx == -1 {
		return s.buildAXFRRecordsLocked()
	}

	// Verify sequential chain from startIdx to current serial.
	expected := clientSerial
	for i := startIdx; i < len(s.history); i++ {
		if s.history[i].oldSerial != expected {
			return s.buildAXFRRecordsLocked()
		}
		expected = s.history[i].newSerial
	}
	if expected != s.serial {
		return s.buildAXFRRecordsLocked()
	}

	curSOA := s.makeSOA(s.serial)
	rrs := make([]dns.RR, 0, 16)
	rrs = append(rrs, curSOA)
	for i := startIdx; i < len(s.history); i++ {
		d := s.history[i]
		rrs = append(rrs, s.makeSOA(d.oldSerial))
		for _, dom := range d.removed {
			rrs = append(rrs, s.makeCNAME(dom))
		}
		rrs = append(rrs, s.makeSOA(d.newSerial))
		for _, dom := range d.added {
			rrs = append(rrs, s.makeCNAME(dom))
		}
	}
	rrs = append(rrs, curSOA)
	return rrs
}

func (s *zoneServer) dnsHandler() dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeFormatError)
			_ = w.WriteMsg(m)
			return
		}

		q := r.Question[0]
		qname := strings.ToLower(dns.Fqdn(q.Name))

		switch q.Qtype {
		case dns.TypeAXFR:
			if qname != s.zoneFQDN {
				s.writeRcode(w, r, dns.RcodeRefused)
				return
			}
			s.mu.RLock()
			rrs := s.buildAXFRRecordsLocked()
			s.mu.RUnlock()
			s.streamTransfer(w, r, rrs)
			return

		case dns.TypeIXFR:
			if qname != s.zoneFQDN {
				s.writeRcode(w, r, dns.RcodeRefused)
				return
			}
			clientSerial, hasClientSOA := extractClientIXFRSerial(r, s.zoneFQDN)
			rrs := s.buildIXFRRecords(clientSerial, hasClientSOA)
			s.streamTransfer(w, r, rrs)
			return
		}

		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true

		if qname != s.zoneFQDN && !strings.HasSuffix(qname, "."+s.zoneFQDN) {
			m.SetRcode(r, dns.RcodeRefused)
			_ = w.WriteMsg(m)
			return
		}

		s.mu.RLock()
		curSerial := s.serial
		_, domainExists := s.domains[strings.TrimSuffix(qname, "."+s.zoneFQDN)]
		s.mu.RUnlock()

		if qname == s.zoneFQDN {
			switch q.Qtype {
			case dns.TypeSOA:
				m.Answer = append(m.Answer, s.makeSOA(curSerial))
			case dns.TypeNS:
				m.Answer = append(m.Answer, &dns.NS{
					Hdr: dns.RR_Header{
						Name:   s.zoneFQDN,
						Rrtype: dns.TypeNS,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					Ns: s.mname,
				})
			default:
				m.Ns = append(m.Ns, s.makeSOA(curSerial))
			}
			_ = w.WriteMsg(m)
			return
		}

		if domainExists {
			dom := strings.TrimSuffix(qname, "."+s.zoneFQDN)
			if q.Qtype == dns.TypeCNAME || q.Qtype == dns.TypeANY || q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, s.makeCNAME(dom))
			} else {
				m.Ns = append(m.Ns, s.makeSOA(curSerial))
			}
		} else {
			m.Rcode = dns.RcodeNameError
			m.Ns = append(m.Ns, s.makeSOA(curSerial))
		}
		_ = w.WriteMsg(m)
	})
}

func (s *zoneServer) writeRcode(w dns.ResponseWriter, r *dns.Msg, rcode int) {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	_ = w.WriteMsg(m)
}

func (s *zoneServer) streamTransfer(w dns.ResponseWriter, r *dns.Msg, rrs []dns.RR) {
	ch := make(chan *dns.Envelope)
	done := make(chan struct{})
	defer close(done)

	go func() {
		defer close(ch)
		for i := 0; i < len(rrs); i += xfrChunkSize {
			end := i + xfrChunkSize
			if end > len(rrs) {
				end = len(rrs)
			}
			select {
			case ch <- &dns.Envelope{RR: rrs[i:end]}:
			case <-done:
				return
			}
		}
	}()

	tr := new(dns.Transfer)
	if err := tr.Out(w, r, ch); err != nil {
		log.Printf("xfr transfer error: %v", err)
	}
}

func extractClientIXFRSerial(r *dns.Msg, zoneFQDN string) (uint32, bool) {
	for _, rr := range r.Ns {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			continue
		}
		if strings.EqualFold(dns.Fqdn(soa.Hdr.Name), zoneFQDN) {
			return soa.Serial, true
		}
	}
	return 0, false
}

func (s *zoneServer) httpHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.status())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /bump", func(w http.ResponseWriter, r *http.Request) {
		var req bumpRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		st := s.bump(req)
		log.Printf("bumped zone=%s serial=%d domains=%d (+%d/-%d)", st.Zone, st.Serial, st.DomainCount, len(req.Add), len(req.Remove))
		writeJSON(w, http.StatusOK, st)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func parseSeedDomains(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return slices.Clone(defaultSeedDomains)
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if norm := normalizeDomain(p); norm != "" {
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return slices.Clone(defaultSeedDomains)
	}
	return out
}

func main() {
	var (
		zone       string
		listenDNS  string
		listenHTTP string
		serial     uint
		domainsCSV string
	)
	flag.StringVar(&zone, "zone", defaultZone, "RPZ zone name to serve")
	flag.StringVar(&listenDNS, "listen-dns", defaultDNSListen, "UDP/TCP DNS listen address")
	flag.StringVar(&listenHTTP, "listen-http", defaultHTTPListen, "HTTP admin API listen address")
	flag.UintVar(&serial, "serial", defaultSerial, "initial SOA serial")
	flag.StringVar(&domainsCSV, "domains", "", "comma-separated initial blocked domains (defaults to built-in lab seed list)")
	flag.Parse()

	srv := newZoneServer(zone, uint32(serial), parseSeedDomains(domainsCSV))

	pc, err := net.ListenPacket("udp", listenDNS)
	if err != nil {
		log.Fatalf("listen udp %s: %v", listenDNS, err)
	}
	ln, err := net.Listen("tcp", listenDNS)
	if err != nil {
		_ = pc.Close()
		log.Fatalf("listen tcp %s: %v", listenDNS, err)
	}
	httpLn, err := net.Listen("tcp", listenHTTP)
	if err != nil {
		_ = pc.Close()
		_ = ln.Close()
		log.Fatalf("listen http %s: %v", listenHTTP, err)
	}

	dnsHandler := srv.dnsHandler()
	udpSrv := &dns.Server{PacketConn: pc, Handler: dnsHandler}
	tcpSrv := &dns.Server{Listener: ln, Handler: dnsHandler}
	httpSrv := &http.Server{Handler: srv.httpHandler()}

	errCh := make(chan error, 3)
	go func() {
		if err := udpSrv.ActivateAndServe(); err != nil {
			errCh <- fmt.Errorf("udp dns: %w", err)
		}
	}()
	go func() {
		if err := tcpSrv.ActivateAndServe(); err != nil {
			errCh <- fmt.Errorf("tcp dns: %w", err)
		}
	}()
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http admin: %w", err)
		}
	}()

	st := srv.status()
	log.Printf("mock-komdigi serving zone=%s serial=%d domains=%d dns=%s http=%s",
		st.Zone, st.Serial, st.DomainCount, listenDNS, listenHTTP)

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	select {
	case <-sigCtx.Done():
		log.Printf("shutting down mock-komdigi")
	case err := <-errCh:
		log.Printf("server error: %v", err)
		os.Exit(1)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	_ = udpSrv.Shutdown()
	_ = tcpSrv.Shutdown()
}
