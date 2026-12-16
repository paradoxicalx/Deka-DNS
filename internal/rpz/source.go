package rpz

import (
	"errors"
	"fmt"
	"hash/crc32"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxSources bounds how many RPZ sources one cluster may configure. Every enabled source is
	// polled and merged into one edge snapshot, so an unbounded list would be an easy way to
	// exhaust memory and upstream goodwill.
	MaxSources = 16

	maxSourceIDLen         = 48
	maxSourceNameLen       = 80
	maxSourceServers       = 8
	minPollIntervalSeconds = 30
	maxPollIntervalSeconds = 7 * 24 * 3600
)

// Source is one RPZ feed the cluster blocks from. Nothing is built in: a cluster with no sources
// makes no outbound RPZ connection at all.
//
// ID is the storage key for the on-disk bundle and the sync state, so two sources may share the
// same DNS zone name while pulling from different servers. Zone is the zone name to transfer.
type Source struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name,omitempty"`
	Zone                string   `json:"zone"`
	Servers             []string `json:"servers,omitempty"`
	PollIntervalSeconds int      `json:"poll_interval_seconds"`
	Mode                SyncMode `json:"mode"`
	// Enabled controls both polling and blocking: a disabled source is neither synchronized nor
	// compiled into the edge snapshot.
	Enabled bool `json:"enabled"`
	// AllowLargeShrink lets a transfer replace this source's list with a much smaller one. Off by
	// default: an empty or collapsed zone is far more likely to be a faulty or hostile upstream
	// than a real delisting of most of the list.
	AllowLargeShrink bool `json:"allow_large_shrink,omitempty"`
}

// DisplayName returns the human label for a source, falling back to its zone and then its id.
func (s Source) DisplayName() string {
	if n := strings.TrimSpace(s.Name); n != "" {
		return n
	}
	if z := strings.TrimSpace(s.Zone); z != "" {
		return z
	}
	return s.ID
}

// ValidateSource checks one source for values that would break storage paths, polling, or the
// transfer itself.
func ValidateSource(s Source) error {
	if err := validateSourceID(s.ID); err != nil {
		return err
	}
	if len(s.Name) > maxSourceNameLen {
		return fmt.Errorf("rpz: source %q name is longer than %d characters", s.ID, maxSourceNameLen)
	}
	if _, err := sanitizeZoneName(s.Zone); err != nil {
		return fmt.Errorf("rpz: source %q: %w", s.ID, err)
	}
	if s.PollIntervalSeconds < minPollIntervalSeconds || s.PollIntervalSeconds > maxPollIntervalSeconds {
		return fmt.Errorf("rpz: source %q poll interval must be between %d and %d seconds", s.ID, minPollIntervalSeconds, maxPollIntervalSeconds)
	}
	switch s.Mode {
	case ModeDirectPull:
		if len(s.Servers) == 0 {
			return fmt.Errorf("rpz: source %q needs at least one server", s.ID)
		}
	case ModeClusterMirror:
		// A mirror copies the bundle from an rpz_puller peer, so it has no upstream of its own.
	default:
		return fmt.Errorf("rpz: source %q has unknown mode %q", s.ID, s.Mode)
	}
	if len(s.Servers) > maxSourceServers {
		return fmt.Errorf("rpz: source %q has more than %d servers", s.ID, maxSourceServers)
	}
	for _, srv := range s.Servers {
		if strings.TrimSpace(srv) == "" {
			return fmt.Errorf("rpz: source %q has a blank server entry", s.ID)
		}
	}
	return nil
}

// ValidateSources checks the whole list: each source on its own, unique ids, and the size cap.
func ValidateSources(sources []Source) error {
	if len(sources) > MaxSources {
		return fmt.Errorf("rpz: at most %d sources are allowed, got %d", MaxSources, len(sources))
	}
	seen := make(map[string]struct{}, len(sources))
	for _, s := range sources {
		if err := ValidateSource(s); err != nil {
			return err
		}
		if _, dup := seen[s.ID]; dup {
			return fmt.Errorf("rpz: duplicate source id %q", s.ID)
		}
		seen[s.ID] = struct{}{}
	}
	return nil
}

func validateSourceID(id string) error {
	if id == "" {
		return errors.New("rpz: source id is required")
	}
	if len(id) > maxSourceIDLen {
		return fmt.Errorf("rpz: source id %q is longer than %d characters", id, maxSourceIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || (c == '.' && i > 0)
		if !ok {
			return fmt.Errorf("rpz: source id %q may only use lowercase letters, digits, '-', '_' and inner '.'", id)
		}
	}
	if strings.Contains(id, "..") || strings.HasSuffix(id, ".") {
		return fmt.Errorf("rpz: source id %q is not a safe file name", id)
	}
	return nil
}

// SourcesFromLegacy converts the single-source configuration that older versions stored under
// the komdigi_config policy into a source list. The id is the old zone name on purpose: the
// bundle file and the sync state were keyed by zone, so they are reused without moving anything.
func SourcesFromLegacy(cfg KomdigiConfig) []Source {
	zone := strings.TrimSpace(cfg.Zone)
	if zone == "" {
		zone = DefaultKomdigiZone
	}
	clean, err := sanitizeZoneName(zone)
	if err != nil {
		clean = DefaultKomdigiZone
	}
	interval := cfg.PollIntervalSeconds
	if interval <= 0 {
		interval = int(DefaultPollInterval.Seconds())
	}
	mode := cfg.Mode
	if mode == "" {
		mode = ModeDirectPull
	}
	servers := append([]string(nil), cfg.PrimaryServers...)
	return []Source{{
		ID:                  clean,
		Name:                clean,
		Zone:                clean,
		Servers:             servers,
		PollIntervalSeconds: interval,
		Mode:                mode,
		Enabled:             cfg.Enabled,
		AllowLargeShrink:    cfg.AllowLargeShrink,
	}}
}

// MergeSortedDomains merges already sorted domain lists into one sorted list without duplicates.
// A single list is returned as is, so the common one-source case costs nothing extra.
func MergeSortedDomains(lists ...[]string) []string {
	switch len(lists) {
	case 0:
		return nil
	case 1:
		return lists[0]
	}
	total := 0
	for _, l := range lists {
		total += len(l)
	}
	out := make([]string, 0, total)
	idx := make([]int, len(lists))
	for {
		best := -1
		for i, l := range lists {
			if idx[i] >= len(l) {
				continue
			}
			if best == -1 || l[idx[i]] < lists[best][idx[best]] {
				best = i
			}
		}
		if best == -1 {
			break
		}
		next := lists[best][idx[best]]
		if n := len(out); n == 0 || out[n-1] != next {
			out = append(out, next)
		}
		for i, l := range lists {
			for idx[i] < len(l) && l[idx[i]] == next {
				idx[i]++
			}
		}
	}
	return out
}

// SourceSerial pairs a source with the serial of the bundle that was compiled for it.
type SourceSerial struct {
	ID     string
	Serial uint32
}

// CombinedSerial folds the per-source serials into the single serial stored in the edge snapshot
// header. One source keeps its own serial, so a cluster that only ever had one list sees the same
// header value as before. With several sources the value is a checksum of every (id, serial) pair,
// independent of order, so a change in any one source changes it.
func CombinedSerial(serials []SourceSerial) uint32 {
	switch len(serials) {
	case 0:
		return 0
	case 1:
		return serials[0].Serial
	}
	parts := make([]string, 0, len(serials))
	for _, s := range serials {
		parts = append(parts, s.ID+"="+strconv.FormatUint(uint64(s.Serial), 10))
	}
	sort.Strings(parts)
	return crc32.ChecksumIEEE([]byte(strings.Join(parts, ";")))
}
