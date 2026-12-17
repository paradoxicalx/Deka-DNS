package edge

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

const (
	// SnapshotMagic identifies DEKASNAP binary files consumed by deka-edge.
	SnapshotMagic = "DEKASNAP"
	// SnapshotFormatVersion is the current binary snapshot format version.
	SnapshotFormatVersion uint16 = 1
	// FlagZstd indicates the payload after the 68-byte header is zstd-compressed.
	FlagZstd uint16 = 0x0001
	// HeaderLen is the fixed big-endian binary header length in bytes.
	HeaderLen = 68

	// MaxMetaLen caps JSON metadata length (128 MiB), matching Rust deka-edge.
	MaxMetaLen = 128 * 1024 * 1024
	// MaxUncompressedPayloadLen caps uncompressed payload length (1.5 GiB), matching Rust deka-edge.
	MaxUncompressedPayloadLen = 1536 * 1024 * 1024
)

// BlockActionKind enumerates supported policy actions for blocked domains.
type BlockActionKind string

const (
	BlockActionRedirect BlockActionKind = "block_page_redirect"
	BlockActionNXDomain BlockActionKind = "nx_domain"
	BlockActionNoData   BlockActionKind = "no_data"
	BlockActionCNAME    BlockActionKind = "cname"
)

// BlockAction represents Rust serde's externally tagged BlockAction enum.
type BlockAction struct {
	Kind  BlockActionKind
	CNAME string
}

// MarshalJSON encodes BlockAction in Rust serde snake_case format.
func (b BlockAction) MarshalJSON() ([]byte, error) {
	switch b.Kind {
	case BlockActionRedirect, BlockActionNXDomain, BlockActionNoData:
		return json.Marshal(string(b.Kind))
	case BlockActionCNAME:
		if strings.TrimSpace(b.CNAME) == "" {
			return nil, errors.New("edge: cname block action requires non-empty target")
		}
		return json.Marshal(struct {
			Cname string `json:"cname"`
		}{Cname: b.CNAME})
	default:
		return nil, fmt.Errorf("edge: unsupported block action kind %q", b.Kind)
	}
}

// UnmarshalJSON decodes BlockAction from Rust serde snake_case JSON.
func (b *BlockAction) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return errors.New("edge: block action cannot be null")
	}

	if trimmed[0] == '"' {
		var kind string
		if err := json.Unmarshal(trimmed, &kind); err != nil {
			return fmt.Errorf("edge: decode block action string: %w", err)
		}
		switch BlockActionKind(kind) {
		case BlockActionRedirect, BlockActionNXDomain, BlockActionNoData:
			b.Kind = BlockActionKind(kind)
			b.CNAME = ""
			return nil
		default:
			return fmt.Errorf("edge: unknown block action %q", kind)
		}
	}

	if trimmed[0] == '{' {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return fmt.Errorf("edge: decode block action object: %w", err)
		}
		rawCname, ok := obj["cname"]
		if !ok || len(obj) != 1 {
			return errors.New("edge: block action object must contain only \"cname\"")
		}
		var target string
		if len(bytes.TrimSpace(rawCname)) == 0 || bytes.Equal(bytes.TrimSpace(rawCname), []byte("null")) {
			return errors.New("edge: cname block action target cannot be null")
		}
		if err := json.Unmarshal(rawCname, &target); err != nil {
			return fmt.Errorf("edge: decode cname block action target: %w", err)
		}
		if strings.TrimSpace(target) == "" {
			return errors.New("edge: cname block action target cannot be empty")
		}
		b.Kind = BlockActionCNAME
		b.CNAME = target
		return nil
	}

	return fmt.Errorf("edge: invalid block action JSON %s", string(trimmed))
}

// RrlConfig mirrors Rust RrlConfig for ingress response rate limiting.
type RrlConfig struct {
	Enabled       bool   `json:"enabled"`
	PerIPQPS      uint32 `json:"per_ip_qps"`
	PerPrefixQPS  uint32 `json:"per_prefix_qps"`
	Burst         uint32 `json:"burst"`
	SlipRatio     uint32 `json:"slip_ratio"`
	IPv4PrefixLen uint8  `json:"ipv4_prefix_len"`
	IPv6PrefixLen uint8  `json:"ipv6_prefix_len"`
}

// SoaSpec mirrors Rust SoaSpec for authoritative reverse DNS zones.
type SoaSpec struct {
	MName   string `json:"mname"`
	RName   string `json:"rname"`
	Serial  uint32 `json:"serial"`
	Refresh uint32 `json:"refresh"`
	Retry   uint32 `json:"retry"`
	Expire  uint32 `json:"expire"`
	Minimum uint32 `json:"minimum"`
}

// GlueSpec mirrors Rust GlueSpec for nameserver glue records.
type GlueSpec struct {
	Name string   `json:"name"`
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
}

// ReverseZoneSpec mirrors Rust ReverseZoneSpec for public authoritative PTR/SOA/NS zones.
type ReverseZoneSpec struct {
	Zone            string            `json:"zone"`
	TTL             uint32            `json:"ttl"`
	SOA             SoaSpec           `json:"soa"`
	NSRecords       []string          `json:"ns_records"`
	Glue            []GlueSpec        `json:"glue"`
	AutoPTRTemplate *string           `json:"auto_ptr_template"`
	Overrides       map[string]string `json:"overrides"`
}

// SubnetPolicySpec mirrors Rust SubnetPolicySpec for CIDR-based client filtering policies.
type SubnetPolicySpec struct {
	CIDR             string      `json:"cidr"`
	GroupName        string      `json:"group_name"`
	PolicyProfile    uint16      `json:"policy_profile"`
	AllowRecursion   bool        `json:"allow_recursion"`
	FilteringEnabled bool        `json:"filtering_enabled"`
	BlockAction      BlockAction `json:"block_action"`
	BlockIPv4        *string     `json:"block_ipv4"`
	BlockIPv6        *string     `json:"block_ipv6"`
	WhitelistDomains []string    `json:"whitelist_domains"`
}

// LocalOverrideSpec mirrors Rust LocalOverrideSpec for split-horizon local DNS answers.
type LocalOverrideSpec struct {
	Name  string   `json:"name"`
	TTL   uint32   `json:"ttl"`
	A     []string `json:"a"`
	AAAA  []string `json:"aaaa"`
	CNAME *string  `json:"cname"`
	TXT   []string `json:"txt"`
}

// CustomBlockRuleSpec mirrors Rust CustomBlockRuleSpec for custom operator blocklists.
type CustomBlockRuleSpec struct {
	Domain string       `json:"domain"`
	Action *BlockAction `json:"action"`
}

// SnapshotMeta mirrors Rust SnapshotMeta JSON embedded inside DEKASNAP payloads.
type SnapshotMeta struct {
	RRL              RrlConfig             `json:"rrl"`
	ReverseZones     []ReverseZoneSpec     `json:"reverse_zones"`
	SubnetPolicies   []SubnetPolicySpec    `json:"subnet_policies"`
	LocalOverrides   []LocalOverrideSpec   `json:"local_overrides"`
	WhitelistDomains []string              `json:"whitelist_domains"`
	CustomBlocklist  []CustomBlockRuleSpec `json:"custom_blocklist"`
	DefaultBlockIPv4 *string               `json:"default_block_ipv4"`
	DefaultBlockIPv6 *string               `json:"default_block_ipv6"`
	BlockTTL         uint32                `json:"block_ttl"`
}

// SnapshotHeader represents the 68-byte big-endian DEKASNAP v1 file header.
type SnapshotHeader struct {
	FormatVersion   uint16
	Flags           uint16
	SnapshotVersion uint64
	KomdigiSerial   uint32
	CreatedAt       uint64
	PayloadLen      uint32
	PayloadSHA256   [32]byte
}

// TrimNonEmptyPtr returns a trimmed copy of p, or nil when p is nil or whitespace-only.
func TrimNonEmptyPtr(p *string) *string {
	if p == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*p)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

// normalizeSnapshotMeta replaces nil slices and maps with empty non-nil values
// because Rust serde Vec<T> and HashMap<String, String> reject JSON null, and
// normalizes optional string pointers so empty/whitespace values become nil.
func normalizeSnapshotMeta(meta SnapshotMeta) SnapshotMeta {
	meta.DefaultBlockIPv4 = TrimNonEmptyPtr(meta.DefaultBlockIPv4)
	meta.DefaultBlockIPv6 = TrimNonEmptyPtr(meta.DefaultBlockIPv6)

	if meta.ReverseZones == nil {
		meta.ReverseZones = []ReverseZoneSpec{}
	} else {
		zones := make([]ReverseZoneSpec, len(meta.ReverseZones))
		for i, z := range meta.ReverseZones {
			z.AutoPTRTemplate = TrimNonEmptyPtr(z.AutoPTRTemplate)
			if z.NSRecords == nil {
				z.NSRecords = []string{}
			}
			if z.Glue == nil {
				z.Glue = []GlueSpec{}
			} else {
				glue := make([]GlueSpec, len(z.Glue))
				for j, g := range z.Glue {
					if g.IPv4 == nil {
						g.IPv4 = []string{}
					}
					if g.IPv6 == nil {
						g.IPv6 = []string{}
					}
					glue[j] = g
				}
				z.Glue = glue
			}
			if z.Overrides == nil {
				z.Overrides = map[string]string{}
			}
			zones[i] = z
		}
		meta.ReverseZones = zones
	}

	if meta.SubnetPolicies == nil {
		meta.SubnetPolicies = []SubnetPolicySpec{}
	} else {
		policies := make([]SubnetPolicySpec, len(meta.SubnetPolicies))
		for i, p := range meta.SubnetPolicies {
			p.BlockIPv4 = TrimNonEmptyPtr(p.BlockIPv4)
			p.BlockIPv6 = TrimNonEmptyPtr(p.BlockIPv6)
			if p.WhitelistDomains == nil {
				p.WhitelistDomains = []string{}
			}
			policies[i] = p
		}
		meta.SubnetPolicies = policies
	}

	if meta.LocalOverrides == nil {
		meta.LocalOverrides = []LocalOverrideSpec{}
	} else {
		overrides := make([]LocalOverrideSpec, len(meta.LocalOverrides))
		for i, o := range meta.LocalOverrides {
			o.CNAME = TrimNonEmptyPtr(o.CNAME)
			if o.A == nil {
				o.A = []string{}
			}
			if o.AAAA == nil {
				o.AAAA = []string{}
			}
			if o.TXT == nil {
				o.TXT = []string{}
			}
			overrides[i] = o
		}
		meta.LocalOverrides = overrides
	}

	if meta.WhitelistDomains == nil {
		meta.WhitelistDomains = []string{}
	}
	if meta.CustomBlocklist == nil {
		meta.CustomBlocklist = []CustomBlockRuleSpec{}
	}
	return meta
}

func encodePayload(meta SnapshotMeta, rpzDomains []string) ([]byte, error) {
	normalizedMeta := normalizeSnapshotMeta(meta)
	metaJSON, err := json.Marshal(normalizedMeta)
	if err != nil {
		return nil, fmt.Errorf("edge: marshal snapshot meta: %w", err)
	}
	if len(metaJSON) > MaxMetaLen {
		return nil, fmt.Errorf("edge: snapshot meta length %d exceeds max %d", len(metaJSON), MaxMetaLen)
	}
	if len(rpzDomains) > math.MaxUint32 {
		return nil, errors.New("edge: rpz domain count overflows uint32")
	}

	var buf bytes.Buffer
	var u32 [4]byte

	binary.BigEndian.PutUint32(u32[:], uint32(len(metaJSON)))
	buf.Write(u32[:])
	buf.Write(metaJSON)

	binary.BigEndian.PutUint32(u32[:], uint32(len(rpzDomains)))
	buf.Write(u32[:])

	for _, rawDomain := range rpzDomains {
		norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(rawDomain), "."))
		if norm == "" || strings.ContainsAny(norm, "\r\n") || !utf8.ValidString(norm) {
			return nil, fmt.Errorf("edge: invalid RPZ domain entry %q", rawDomain)
		}
		buf.WriteString(norm)
		buf.WriteByte('\n')
		if uint64(buf.Len()) > MaxUncompressedPayloadLen {
			return nil, fmt.Errorf("edge: uncompressed payload exceeds max %d bytes", MaxUncompressedPayloadLen)
		}
	}

	if uint64(buf.Len()) > MaxUncompressedPayloadLen {
		return nil, fmt.Errorf("edge: uncompressed payload exceeds max %d bytes", MaxUncompressedPayloadLen)
	}
	return buf.Bytes(), nil
}

// EncodeSnapshot encodes a DEKASNAP v1 binary snapshot into w and returns its 68-byte header.
func EncodeSnapshot(
	w io.Writer,
	snapshotVersion uint64,
	komdigiSerial uint32,
	createdAt int64,
	meta SnapshotMeta,
	rpzDomains []string,
	compressZstd bool,
) (SnapshotHeader, error) {
	if createdAt < 0 {
		return SnapshotHeader{}, fmt.Errorf("edge: negative createdAt %d", createdAt)
	}

	payload, err := encodePayload(meta, rpzDomains)
	if err != nil {
		return SnapshotHeader{}, err
	}

	var flags uint16
	onDiskPayload := payload
	if compressZstd {
		flags = FlagZstd
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			return SnapshotHeader{}, fmt.Errorf("edge: init zstd encoder: %w", err)
		}
		onDiskPayload = enc.EncodeAll(payload, make([]byte, 0, len(payload)/2+64))
		if closeErr := enc.Close(); closeErr != nil {
			return SnapshotHeader{}, fmt.Errorf("edge: close zstd encoder: %w", closeErr)
		}
	}

	if len(onDiskPayload) > math.MaxUint32 {
		return SnapshotHeader{}, errors.New("edge: payload length overflows uint32")
	}

	sum := sha256.Sum256(onDiskPayload)
	hdr := SnapshotHeader{
		FormatVersion:   SnapshotFormatVersion,
		Flags:           flags,
		SnapshotVersion: snapshotVersion,
		KomdigiSerial:   komdigiSerial,
		CreatedAt:       uint64(createdAt),
		PayloadLen:      uint32(len(onDiskPayload)),
		PayloadSHA256:   sum,
	}

	var rawHdr [HeaderLen]byte
	copy(rawHdr[0:8], SnapshotMagic)
	binary.BigEndian.PutUint16(rawHdr[8:10], hdr.FormatVersion)
	binary.BigEndian.PutUint16(rawHdr[10:12], hdr.Flags)
	binary.BigEndian.PutUint64(rawHdr[12:20], hdr.SnapshotVersion)
	binary.BigEndian.PutUint32(rawHdr[20:24], hdr.KomdigiSerial)
	binary.BigEndian.PutUint64(rawHdr[24:32], hdr.CreatedAt)
	binary.BigEndian.PutUint32(rawHdr[32:36], hdr.PayloadLen)
	copy(rawHdr[36:68], hdr.PayloadSHA256[:])

	if err := writeAll(w, rawHdr[:]); err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: write snapshot header: %w", err)
	}
	if err := writeAll(w, onDiskPayload); err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: write snapshot payload: %w", err)
	}
	return hdr, nil
}

// WriteSnapshotFile atomically encodes and writes a DEKASNAP v1 file to path with 0644 permissions.
func WriteSnapshotFile(
	path string,
	snapshotVersion uint64,
	komdigiSerial uint32,
	createdAt int64,
	meta SnapshotMeta,
	rpzDomains []string,
	compressZstd bool,
) (SnapshotHeader, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: create snapshot dir %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".deka-snap-*.tmp")
	if err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: create temp snapshot file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hdr, err := EncodeSnapshot(tmp, snapshotVersion, komdigiSerial, createdAt, meta, rpzDomains, compressZstd)
	if err != nil {
		return SnapshotHeader{}, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: chmod temp snapshot file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: sync temp snapshot file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: close temp snapshot file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: rename snapshot file to %q: %w", path, err)
	}
	cleanup = false
	return hdr, nil
}

// ReadSnapshotHeader reads and validates the 68-byte DEKASNAP v1 header from r.
func ReadSnapshotHeader(r io.Reader) (SnapshotHeader, error) {
	var buf [HeaderLen]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return SnapshotHeader{}, fmt.Errorf("edge: read snapshot header: %w", err)
	}
	if string(buf[0:8]) != SnapshotMagic {
		return SnapshotHeader{}, fmt.Errorf("edge: invalid snapshot magic %q", string(buf[0:8]))
	}
	version := binary.BigEndian.Uint16(buf[8:10])
	if version != SnapshotFormatVersion {
		return SnapshotHeader{}, fmt.Errorf("edge: unsupported snapshot format version %d", version)
	}
	flags := binary.BigEndian.Uint16(buf[10:12])
	if flags&^FlagZstd != 0 {
		return SnapshotHeader{}, fmt.Errorf("edge: unsupported snapshot flags 0x%04x", flags)
	}

	var hdr SnapshotHeader
	hdr.FormatVersion = version
	hdr.Flags = flags
	hdr.SnapshotVersion = binary.BigEndian.Uint64(buf[12:20])
	hdr.KomdigiSerial = binary.BigEndian.Uint32(buf[20:24])
	hdr.CreatedAt = binary.BigEndian.Uint64(buf[24:32])
	hdr.PayloadLen = binary.BigEndian.Uint32(buf[32:36])
	copy(hdr.PayloadSHA256[:], buf[36:68])
	return hdr, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
