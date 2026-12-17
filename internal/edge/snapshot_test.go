package edge

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func strPtr(s string) *string {
	return &s
}

func TestBlockActionJSON(t *testing.T) {
	cases := []struct {
		name string
		act  BlockAction
		want string
	}{
		{
			name: "block_page_redirect",
			act:  BlockAction{Kind: BlockActionRedirect},
			want: `"block_page_redirect"`,
		},
		{
			name: "nx_domain",
			act:  BlockAction{Kind: BlockActionNXDomain},
			want: `"nx_domain"`,
		},
		{
			name: "no_data",
			act:  BlockAction{Kind: BlockActionNoData},
			want: `"no_data"`,
		},
		{
			name: "cname",
			act:  BlockAction{Kind: BlockActionCNAME, CNAME: "walled.deka.net.id."},
			want: `{"cname":"walled.deka.net.id."}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.act)
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}
			if string(raw) != tc.want {
				t.Fatalf("Marshal got %s, want %s", raw, tc.want)
			}

			var decoded BlockAction
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("Unmarshal failed: %v", err)
			}
			if decoded != tc.act {
				t.Fatalf("round-trip mismatch: got %+v, want %+v", decoded, tc.act)
			}
		})
	}

	for _, bad := range []string{`null`, `"unknown"`, `{}`, `{"cname":""}`, `{"cname":123}`, `123`} {
		var decoded BlockAction
		if err := json.Unmarshal([]byte(bad), &decoded); err == nil {
			t.Fatalf("expected Unmarshal(%s) to fail, got %+v", bad, decoded)
		}
	}
}

func TestEncodeSnapshotHeaderLayoutAndNormalization(t *testing.T) {
	meta := SnapshotMeta{
		RRL: RrlConfig{
			Enabled:       true,
			PerIPQPS:      150,
			PerPrefixQPS:  1200,
			Burst:         60,
			SlipRatio:     2,
			IPv4PrefixLen: 24,
			IPv6PrefixLen: 56,
		},
		ReverseZones: []ReverseZoneSpec{
			{
				Zone: "196.180.103.in-addr.arpa.",
				TTL:  3600,
				SOA: SoaSpec{
					MName:   "ns.deka.net.id.",
					RName:   "noc.deka.net.id.",
					Serial:  2026120501,
					Refresh: 3600,
					Retry:   600,
					Expire:  604800,
					Minimum: 300,
				},
				// Leave NSRecords, Overrides nil to verify non-null normalization; include Glue with nil IPv4/IPv6.
				Glue: []GlueSpec{
					{Name: "ns1.deka.net.id."},
				},
			},
		},
		SubnetPolicies: []SubnetPolicySpec{
			{
				CIDR:             "103.180.196.0/24",
				GroupName:        "pppoe-pop-a",
				PolicyProfile:    1,
				AllowRecursion:   true,
				FilteringEnabled: true,
				BlockAction:      BlockAction{Kind: BlockActionRedirect},
				BlockIPv4:        strPtr("103.180.196.169"),
				// Leave WhitelistDomains nil to verify [].
			},
		},
		LocalOverrides: []LocalOverrideSpec{
			{
				Name: "portal.deka.local.",
				TTL:  60,
				A:    []string{"10.0.0.10"},
				// Leave AAAA, TXT nil to verify [].
			},
		},
		// Leave WhitelistDomains nil to verify [], include CustomBlocklist with CNAME action.
		CustomBlocklist: []CustomBlockRuleSpec{
			{
				Domain: "custom.bad.test",
				Action: &BlockAction{Kind: BlockActionCNAME, CNAME: "walled.deka.net.id."},
			},
		},
		DefaultBlockIPv4: strPtr("103.180.196.169"),
		BlockTTL:         60,
	}

	domains := []string{"Judi.Test.", "  phishing.example  "}

	for _, compress := range []bool{false, true} {
		t.Run(map[bool]string{false: "uncompressed", true: "zstd"}[compress], func(t *testing.T) {
			var buf bytes.Buffer
			hdr, err := EncodeSnapshot(&buf, 42, 2026120509, 1765000123, meta, domains, compress)
			if err != nil {
				t.Fatalf("EncodeSnapshot failed: %v", err)
			}

			raw := buf.Bytes()
			if len(raw) < HeaderLen {
				t.Fatalf("encoded snapshot shorter than header: %d", len(raw))
			}

			// Pin exact 68-byte big-endian header offsets.
			if got := string(raw[0:8]); got != SnapshotMagic {
				t.Fatalf("magic = %q, want %q", got, SnapshotMagic)
			}
			if got := binary.BigEndian.Uint16(raw[8:10]); got != SnapshotFormatVersion {
				t.Fatalf("format_version = %d, want %d", got, SnapshotFormatVersion)
			}
			wantFlags := uint16(0)
			if compress {
				wantFlags = FlagZstd
			}
			if got := binary.BigEndian.Uint16(raw[10:12]); got != wantFlags {
				t.Fatalf("flags = 0x%04x, want 0x%04x", got, wantFlags)
			}
			if got := binary.BigEndian.Uint64(raw[12:20]); got != 42 {
				t.Fatalf("snapshot_version = %d, want 42", got)
			}
			if got := binary.BigEndian.Uint32(raw[20:24]); got != 2026120509 {
				t.Fatalf("komdigi_serial = %d, want 2026120509", got)
			}
			if got := binary.BigEndian.Uint64(raw[24:32]); got != 1765000123 {
				t.Fatalf("created_at = %d, want 1765000123", got)
			}
			payloadLen := binary.BigEndian.Uint32(raw[32:36])
			onDiskPayload := raw[HeaderLen:]
			if int(payloadLen) != len(onDiskPayload) {
				t.Fatalf("payload_len = %d, actual on-disk payload len = %d", payloadLen, len(onDiskPayload))
			}
			wantSHA := sha256.Sum256(onDiskPayload)
			if !bytes.Equal(raw[36:68], wantSHA[:]) {
				t.Fatalf("payload_sha256 mismatch")
			}

			parsedHdr, err := ReadSnapshotHeader(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("ReadSnapshotHeader failed: %v", err)
			}
			if parsedHdr != hdr {
				t.Fatalf("ReadSnapshotHeader mismatch: got %+v, want %+v", parsedHdr, hdr)
			}

			// Decode payload (decompressing if FlagZstd) and verify layout + non-null JSON fields.
			payload := onDiskPayload
			if compress {
				dec, err := zstd.NewReader(nil)
				if err != nil {
					t.Fatal(err)
				}
				payload, err = dec.DecodeAll(onDiskPayload, nil)
				dec.Close()
				if err != nil {
					t.Fatalf("zstd DecodeAll failed: %v", err)
				}
			}

			metaLen := binary.BigEndian.Uint32(payload[0:4])
			metaBytes := payload[4 : 4+metaLen]
			var metaMap map[string]any
			if err := json.Unmarshal(metaBytes, &metaMap); err != nil {
				t.Fatalf("unmarshal metaMap failed: %v", err)
			}
			// Non-optional slices/maps must never be null for Rust serde Vec<T>/HashMap.
			for _, key := range []string{"reverse_zones", "subnet_policies", "local_overrides", "whitelist_domains", "custom_blocklist"} {
				if metaMap[key] == nil {
					t.Fatalf("meta.%s serialized as null instead of []", key)
				}
			}
			rz := metaMap["reverse_zones"].([]any)[0].(map[string]any)
			for _, key := range []string{"ns_records", "glue", "overrides"} {
				if rz[key] == nil {
					t.Fatalf("reverse_zones[0].%s serialized as null", key)
				}
			}
			glue0 := rz["glue"].([]any)[0].(map[string]any)
			for _, key := range []string{"ipv4", "ipv6"} {
				if glue0[key] == nil {
					t.Fatalf("reverse_zones[0].glue[0].%s serialized as null", key)
				}
			}
			cb0 := metaMap["custom_blocklist"].([]any)[0].(map[string]any)
			actMap := cb0["action"].(map[string]any)
			if actMap["cname"] != "walled.deka.net.id." {
				t.Fatalf("custom_blocklist[0].action = %#v, want cname", actMap)
			}
			sp := metaMap["subnet_policies"].([]any)[0].(map[string]any)
			if sp["whitelist_domains"] == nil {
				t.Fatalf("subnet_policies[0].whitelist_domains serialized as null")
			}
			lo := metaMap["local_overrides"].([]any)[0].(map[string]any)
			for _, key := range []string{"aaaa", "txt"} {
				if lo[key] == nil {
					t.Fatalf("local_overrides[0].%s serialized as null", key)
				}
			}

			rpzOffset := 4 + int(metaLen)
			rpzCount := binary.BigEndian.Uint32(payload[rpzOffset : rpzOffset+4])
			if rpzCount != 2 {
				t.Fatalf("rpz_count = %d, want 2", rpzCount)
			}
			rpzLines := string(payload[rpzOffset+4:])
			if rpzLines != "judi.test\nphishing.example\n" {
				t.Fatalf("rpz_lines = %q, want %q", rpzLines, "judi.test\nphishing.example\n")
			}
		})
	}
}

func TestWriteSnapshotFileAtomicAndHeaderErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshots", "active-edge.bin")

	meta := SnapshotMeta{BlockTTL: 60}
	hdr1, err := WriteSnapshotFile(path, 1, 100, 1765000001, meta, []string{"one.test"}, true)
	if err != nil {
		t.Fatalf("first WriteSnapshotFile failed: %v", err)
	}
	if hdr1.SnapshotVersion != 1 {
		t.Fatalf("expected version 1, got %d", hdr1.SnapshotVersion)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat snapshot file: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("expected file mode 0644, got %04o", info.Mode().Perm())
	}

	// Overwrite atomically with version 2.
	hdr2, err := WriteSnapshotFile(path, 2, 101, 1765000002, meta, []string{"one.test", "two.test"}, true)
	if err != nil {
		t.Fatalf("second WriteSnapshotFile failed: %v", err)
	}
	if hdr2.SnapshotVersion != 2 {
		t.Fatalf("expected version 2, got %d", hdr2.SnapshotVersion)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gotHdr, err := ReadSnapshotHeader(f)
	if err != nil {
		t.Fatal(err)
	}
	if gotHdr != hdr2 {
		t.Fatalf("on-disk header = %+v, want %+v", gotHdr, hdr2)
	}

	// Ensure no leftover temp files remain in snapshots directory.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}

	// Error cases for EncodeSnapshot & ReadSnapshotHeader.
	var discard bytes.Buffer
	if _, err := EncodeSnapshot(&discard, 1, 1, -1, meta, nil, false); err == nil {
		t.Fatal("expected error for negative createdAt")
	}
	if _, err := EncodeSnapshot(&discard, 1, 1, 1, meta, []string{"bad\ndomain.test"}, false); err == nil {
		t.Fatal("expected error for newline in RPZ domain")
	}
	if _, err := EncodeSnapshot(&discard, 1, 1, 1, meta, []string{"   "}, false); err == nil {
		t.Fatal("expected error for empty RPZ domain")
	}

	badMagic := make([]byte, HeaderLen)
	copy(badMagic[:8], "BADMAGIC")
	if _, err := ReadSnapshotHeader(bytes.NewReader(badMagic)); err == nil {
		t.Fatal("expected error for invalid magic")
	}
	badVer := make([]byte, HeaderLen)
	copy(badVer[:8], SnapshotMagic)
	binary.BigEndian.PutUint16(badVer[8:10], 99)
	if _, err := ReadSnapshotHeader(bytes.NewReader(badVer)); err == nil {
		t.Fatal("expected error for unsupported version")
	}
	badFlags := make([]byte, HeaderLen)
	copy(badFlags[:8], SnapshotMagic)
	binary.BigEndian.PutUint16(badFlags[8:10], SnapshotFormatVersion)
	binary.BigEndian.PutUint16(badFlags[10:12], 0x0002)
	if _, err := ReadSnapshotHeader(bytes.NewReader(badFlags)); err == nil {
		t.Fatal("expected error for unsupported flags")
	}
	if _, err := ReadSnapshotHeader(bytes.NewReader([]byte("DEKASNAP"))); err == nil {
		t.Fatal("expected error for truncated header")
	}
}

func TestNormalizeSnapshotMetaEmptyOptionalPointers(t *testing.T) {
	meta := SnapshotMeta{
		ReverseZones: []ReverseZoneSpec{
			{
				Zone:            "196.180.103.in-addr.arpa.",
				TTL:             3600,
				AutoPTRTemplate: strPtr("   "),
			},
		},
		SubnetPolicies: []SubnetPolicySpec{
			{
				CIDR:             "10.0.0.0/8",
				GroupName:        "lan",
				PolicyProfile:    1,
				AllowRecursion:   true,
				FilteringEnabled: true,
				BlockAction:      BlockAction{Kind: BlockActionRedirect},
				BlockIPv4:        strPtr(""),
				BlockIPv6:        strPtr("   "),
			},
		},
		LocalOverrides: []LocalOverrideSpec{
			{
				Name:  "portal.deka.local.",
				TTL:   60,
				A:     []string{"10.0.0.1"},
				CNAME: strPtr(""),
			},
		},
		DefaultBlockIPv4: strPtr(" 103.180.196.169 "),
		DefaultBlockIPv6: strPtr("   "),
		BlockTTL:         60,
	}

	var buf bytes.Buffer
	if _, err := EncodeSnapshot(&buf, 1, 1, 1765000001, meta, nil, false); err != nil {
		t.Fatalf("EncodeSnapshot failed: %v", err)
	}
	payload := buf.Bytes()[HeaderLen:]
	metaLen := binary.BigEndian.Uint32(payload[0:4])
	var metaMap map[string]any
	if err := json.Unmarshal(payload[4:4+metaLen], &metaMap); err != nil {
		t.Fatalf("unmarshal metaMap failed: %v", err)
	}

	if metaMap["default_block_ipv4"] != "103.180.196.169" {
		t.Fatalf("expected trimmed default_block_ipv4, got %#v", metaMap["default_block_ipv4"])
	}
	if metaMap["default_block_ipv6"] != nil {
		t.Fatalf("expected empty default_block_ipv6 to normalize to nil, got %#v", metaMap["default_block_ipv6"])
	}
	rz := metaMap["reverse_zones"].([]any)[0].(map[string]any)
	if rz["auto_ptr_template"] != nil {
		t.Fatalf("expected blank auto_ptr_template to normalize to nil, got %#v", rz["auto_ptr_template"])
	}
	sp := metaMap["subnet_policies"].([]any)[0].(map[string]any)
	if sp["block_ipv4"] != nil || sp["block_ipv6"] != nil {
		t.Fatalf("expected empty subnet block_ipv4/block_ipv6 to normalize to nil, got v4=%#v v6=%#v", sp["block_ipv4"], sp["block_ipv6"])
	}
	lo := metaMap["local_overrides"].([]any)[0].(map[string]any)
	if lo["cname"] != nil {
		t.Fatalf("expected empty local_override cname to normalize to nil, got %#v", lo["cname"])
	}
}

func TestSnapshotScaleLimits(t *testing.T) {
	if MaxMetaLen != 128*1024*1024 {
		t.Fatalf("MaxMetaLen = %d, want %d", MaxMetaLen, 128*1024*1024)
	}
	if MaxUncompressedPayloadLen != 1536*1024*1024 {
		t.Fatalf("MaxUncompressedPayloadLen = %d, want %d", MaxUncompressedPayloadLen, 1536*1024*1024)
	}
}
