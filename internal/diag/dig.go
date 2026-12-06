package diag

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const defaultDigTimeout = 5 * time.Second

// DigRequest defines a structured DNS diagnostic query.
type DigRequest struct {
	Domain string `json:"domain"`
	QType  string `json:"qtype"`
	UseTCP bool   `json:"use_tcp"`
}

// DigRecord represents a single formatted resource record in a dig response.
type DigRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

// DigResult contains the structured outcome of executing a dig query against one node.
type DigResult struct {
	NodeID        string      `json:"node_id"`
	Server        string      `json:"server"`
	Domain        string      `json:"domain"`
	QType         string      `json:"qtype"`
	Rcode         string      `json:"rcode"`
	Authoritative bool        `json:"authoritative"`
	LatencyMs     float64     `json:"latency_ms"`
	Answers       []DigRecord `json:"answers"`
	Authorities   []DigRecord `json:"authorities"`
	Error         string      `json:"error,omitempty"`
}

// RunDig executes a single DNS diagnostic query against serverAddr over UDP or TCP
// and returns a structured DigResult without panicking on network or input errors.
func RunDig(ctx context.Context, nodeID, serverAddr string, req DigRequest, timeout time.Duration) DigResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultDigTimeout
	}

	rawServer := strings.TrimSpace(serverAddr)
	rawDomain := strings.TrimSpace(req.Domain)
	rawQType := strings.ToUpper(strings.TrimSpace(req.QType))
	if rawQType == "" {
		rawQType = "A"
	}

	res := DigResult{
		NodeID:      nodeID,
		Server:      rawServer,
		Domain:      rawDomain,
		QType:       rawQType,
		Answers:     []DigRecord{},
		Authorities: []DigRecord{},
	}

	if rawServer == "" {
		res.Error = "server address must not be empty"
		return res
	}
	targetAddr := ensurePort(rawServer, "53")
	res.Server = targetAddr

	if rawDomain == "" {
		res.Error = "domain must not be empty"
		return res
	}
	fqdn := dns.Fqdn(rawDomain)
	if _, ok := dns.IsDomainName(fqdn); !ok {
		res.Error = fmt.Sprintf("invalid domain %q", req.Domain)
		return res
	}
	res.Domain = fqdn

	qtype, ok := dns.StringToType[rawQType]
	if !ok {
		res.Error = fmt.Sprintf("unsupported qtype %q", req.QType)
		return res
	}

	network := "udp"
	if req.UseTCP {
		network = "tcp"
	}

	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, qtype)
	msg.RecursionDesired = true

	client := &dns.Client{
		Net:     network,
		Timeout: timeout,
	}

	start := time.Now()
	resp, rtt, err := client.ExchangeContext(ctx, msg, targetAddr)
	if rtt > 0 {
		res.LatencyMs = float64(rtt.Microseconds()) / 1000.0
	} else {
		res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if resp == nil {
		res.Error = "empty DNS response"
		return res
	}

	if rcodeStr, known := dns.RcodeToString[resp.Rcode]; known {
		res.Rcode = rcodeStr
	} else {
		res.Rcode = strconv.Itoa(resp.Rcode)
	}
	res.Authoritative = resp.Authoritative
	res.Answers = formatRRs(resp.Answer)
	res.Authorities = formatRRs(resp.Ns)
	return res
}

func formatRRs(rrs []dns.RR) []DigRecord {
	out := make([]DigRecord, 0, len(rrs))
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		hdr := rr.Header()
		rrType, ok := dns.TypeToString[hdr.Rrtype]
		if !ok {
			rrType = fmt.Sprintf("TYPE%d", hdr.Rrtype)
		}
		value := strings.TrimSpace(strings.TrimPrefix(rr.String(), hdr.String()))
		out = append(out, DigRecord{
			Name:  hdr.Name,
			Type:  rrType,
			TTL:   hdr.Ttl,
			Value: value,
		})
	}
	return out
}

func ensurePort(addr, defaultPort string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	trimmed := strings.TrimPrefix(strings.TrimSuffix(addr, "]"), "[")
	return net.JoinHostPort(trimmed, defaultPort)
}
