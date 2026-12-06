package provisioner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/reverse"
)

// TargetSpec defines the SSH connection parameters, node identity, and provisioning
// options for a target VPS. Sensitive fields (Password, PrivateKeyPEM, Passphrase,
// JoinToken) are strictly RAM-only and excluded from JSON serialization.
type TargetSpec struct {
	Host               string          `json:"host"`
	Port               int             `json:"port"`
	Username           string          `json:"username"`
	Password           string          `json:"-"`
	PrivateKeyPEM      string          `json:"-"`
	Passphrase         string          `json:"-"`
	HostKeyFingerprint string          `json:"host_key_fingerprint,omitempty"`
	TrustHostKey       bool            `json:"trust_host_key,omitempty"`
	NodeName           string          `json:"node_name"`
	AdvertiseAddr      string          `json:"advertise_addr"`
	NodeRole           config.NodeRole `json:"node_role"`
	JoinToken          string          `json:"-"`
	BinaryArch         string          `json:"binary_arch,omitempty"`
	EnableFirewall     bool            `json:"enable_firewall,omitempty"`
	RollbackOnFailure  bool            `json:"rollback_on_failure"`
}

// DefaultTargetSpec returns a TargetSpec with safe default connection and rollback flags.
func DefaultTargetSpec() TargetSpec {
	return TargetSpec{
		Port:              22,
		Username:          "root",
		NodeRole:          config.RoleResolver,
		RollbackOnFailure: true,
	}
}

// UnmarshalJSON decodes TargetSpec JSON while defaulting Port (22), Username ("root"),
// and RollbackOnFailure (true) when omitted, and ignoring any secret fields.
func (s *TargetSpec) UnmarshalJSON(data []byte) error {
	type targetAlias struct {
		Host               string          `json:"host"`
		Port               int             `json:"port"`
		Username           string          `json:"username"`
		HostKeyFingerprint string          `json:"host_key_fingerprint,omitempty"`
		TrustHostKey       bool            `json:"trust_host_key,omitempty"`
		NodeName           string          `json:"node_name"`
		AdvertiseAddr      string          `json:"advertise_addr"`
		NodeRole           config.NodeRole `json:"node_role"`
		BinaryArch         string          `json:"binary_arch,omitempty"`
		EnableFirewall     bool            `json:"enable_firewall,omitempty"`
		RollbackOnFailure  *bool           `json:"rollback_on_failure"`
	}
	var raw targetAlias
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.Host = raw.Host
	s.Port = raw.Port
	if s.Port <= 0 {
		s.Port = 22
	}
	s.Username = raw.Username
	if s.Username == "" {
		s.Username = "root"
	}
	s.HostKeyFingerprint = raw.HostKeyFingerprint
	s.TrustHostKey = raw.TrustHostKey
	s.NodeName = raw.NodeName
	s.AdvertiseAddr = raw.AdvertiseAddr
	s.NodeRole = raw.NodeRole
	s.BinaryArch = raw.BinaryArch
	s.EnableFirewall = raw.EnableFirewall
	if raw.RollbackOnFailure != nil {
		s.RollbackOnFailure = *raw.RollbackOnFailure
	} else {
		s.RollbackOnFailure = true
	}
	return nil
}

// RedactedTargetSummary holds non-secret metadata safe for logging and API responses.
type RedactedTargetSummary struct {
	Host               string          `json:"host"`
	Port               int             `json:"port"`
	Username           string          `json:"username"`
	HostKeyFingerprint string          `json:"host_key_fingerprint,omitempty"`
	TrustHostKey       bool            `json:"trust_host_key"`
	NodeName           string          `json:"node_name"`
	AdvertiseAddr      string          `json:"advertise_addr"`
	NodeRole           config.NodeRole `json:"node_role"`
	BinaryArch         string          `json:"binary_arch,omitempty"`
	EnableFirewall     bool            `json:"enable_firewall"`
	RollbackOnFailure  bool            `json:"rollback_on_failure"`
	HasPassword        bool            `json:"has_password"`
	HasPrivateKey      bool            `json:"has_private_key"`
	HasPassphrase      bool            `json:"has_passphrase"`
	HasJoinToken       bool            `json:"has_join_token"`
}

// String formats the redacted summary without exposing credentials.
func (r RedactedTargetSummary) String() string {
	return fmt.Sprintf(
		"host=%s port=%d user=%s node=%s advertise=%s role=%s arch=%s trust_host_key=%t firewall=%t rollback=%t",
		r.Host, r.Port, r.Username, r.NodeName, r.AdvertiseAddr, r.NodeRole, r.BinaryArch,
		r.TrustHostKey, r.EnableFirewall, r.RollbackOnFailure,
	)
}

// RedactedSummary returns a non-secret summary of TargetSpec.
func (s TargetSpec) RedactedSummary() RedactedTargetSummary {
	return RedactedTargetSummary{
		Host:               s.Host,
		Port:               s.Port,
		Username:           s.Username,
		HostKeyFingerprint: s.HostKeyFingerprint,
		TrustHostKey:       s.TrustHostKey,
		NodeName:           s.NodeName,
		AdvertiseAddr:      s.AdvertiseAddr,
		NodeRole:           s.NodeRole,
		BinaryArch:         s.BinaryArch,
		EnableFirewall:     s.EnableFirewall,
		RollbackOnFailure:  s.RollbackOnFailure,
		HasPassword:        s.Password != "",
		HasPrivateKey:      s.PrivateKeyPEM != "",
		HasPassphrase:      s.Passphrase != "",
		HasJoinToken:       s.JoinToken != "",
	}
}

// String implements fmt.Stringer using RedactedSummary so secrets are never printed.
func (s TargetSpec) String() string {
	return s.RedactedSummary().String()
}

// GoString implements fmt.GoStringer so %#v never exposes secret fields.
func (s TargetSpec) GoString() string {
	return fmt.Sprintf("TargetSpec{%s}", s.RedactedSummary().String())
}

// ClearSecrets clears all in-memory credential and token fields on TargetSpec.
func (s *TargetSpec) ClearSecrets() {
	if s == nil {
		return
	}
	s.Password = ""
	s.PrivateKeyPEM = ""
	s.Passphrase = ""
	s.JoinToken = ""
}

// PreflightReport summarizes target OS, architecture, BIND9 presence, ports, and Unbound readiness.
type PreflightReport struct {
	Host             string   `json:"host"`
	Distro           string   `json:"distro"`
	PackageManager   string   `json:"package_manager"`
	Arch             string   `json:"arch"`
	Bind9Detected    bool     `json:"bind9_detected"`
	Bind9ServiceName string   `json:"bind9_service_name,omitempty"`
	ReverseZoneFiles []string `json:"reverse_zone_files"`
	Port53Busy       bool     `json:"port_53_busy"`
	Port80Busy       bool     `json:"port_80_busy"`
	Port443Busy      bool     `json:"port_443_busy"`
	UnboundInstalled bool     `json:"unbound_installed"`
	Warnings         []string `json:"warnings"`
}

// ProvisionResult reports the outcome of a ProvisionNode run, including any BIND9 backup,
// imported reverse DNS zones, and automatic rollback state.
type ProvisionResult struct {
	NodeName             string                   `json:"node_name"`
	Arch                 string                   `json:"arch"`
	Bind9BackupPath      string                   `json:"bind9_backup_path,omitempty"`
	ImportedReverseZones []reverse.BindImportResult `json:"imported_reverse_zones"`
	RollbackPerformed    bool                     `json:"rollback_performed"`
	Status               string                   `json:"status"`
}

// EngineConfig configures binary artifact resolution, verification timeouts, and clock source.
type EngineConfig struct {
	ArtifactDir       string                                               `json:"artifact_dir"`
	EdgeBinaryPath    string                                               `json:"edge_binary_path,omitempty"`
	ControlBinaryPath string                                               `json:"control_binary_path,omitempty"`
	ArtifactResolver  func(arch string) (edgePath, controlPath string, err error) `json:"-"`
	VerifyTimeout     time.Duration                                        `json:"verify_timeout"`
	Now               func() time.Time                                     `json:"-"`
}

// VerifyFunc validates a freshly provisioned node before completing provisioning.
type VerifyFunc func(ctx context.Context, sess RemoteSession, spec TargetSpec) error

// RemoteSession abstracts SSH command execution and SFTP file transfer on a target VPS.
type RemoteSession interface {
	Run(ctx context.Context, cmd string) (stdout, stderr string, err error)
	UploadBytes(ctx context.Context, remotePath string, data []byte, mode os.FileMode) error
	UploadFile(ctx context.Context, localPath, remotePath string, mode os.FileMode) error
	DownloadFile(ctx context.Context, remotePath string, maxBytes int64) ([]byte, error)
	Close() error
}

// SessionDialer opens an authenticated RemoteSession to a target host.
type SessionDialer interface {
	Dial(ctx context.Context, spec TargetSpec) (RemoteSession, error)
}
