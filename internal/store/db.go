package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const lamportMetaKey = "lamport_clock"

// maxLamportValue bounds any Lamport value accepted from a peer. Real clocks count writes, so they
// stay tiny; a value near MaxInt64 can only come from a buggy or hostile peer and would wrap the
// local clock negative.
const maxLamportValue int64 = 1 << 60

// ErrLamportOutOfRange is returned for a remote Lamport value above maxLamportValue.
var ErrLamportOutOfRange = errors.New("store: lamport value out of range")

var (
	// ErrNotFound indicates a requested record does not exist.
	ErrNotFound = sql.ErrNoRows
	// ErrInvalidJoinToken indicates a token is missing, revoked, expired, exhausted, or mismatched.
	ErrInvalidJoinToken = errors.New("store: invalid, expired, revoked, or exhausted join token")
	// ErrCheckpointBusy indicates a reader kept the WAL from being fully checkpointed and truncated.
	ErrCheckpointBusy = errors.New("store: wal checkpoint blocked by an active reader")
	// ErrPolicyUnchanged signals ApplyPolicyTransform to exit cleanly without writing or bumping versions.
	ErrPolicyUnchanged = errors.New("store: policy unchanged")
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store manages the local SQLite WAL database and cluster state repositories.
//
// Reads and writes use separate connections. In WAL mode a reader never waits for the writer, so a
// long telemetry flush, prune, or VACUUM cannot stop the node from answering its peers. Dashboard
// telemetry scans get their own small pool so they cannot use up the control-plane readers.
// In-memory databases exist per connection, so there all three handles are the same.
type Store struct {
	db            *sql.DB // the single writer
	read          *sql.DB // control-plane reads: peers, users, policies, metadata, alerts
	telemetryRead *sql.DB // potentially slow telemetry scans
	dbPath        string
}

const (
	controlReadConns   = 4
	telemetryReadConns = 2
)

type rowScanner interface {
	Scan(dest ...any) error
}

// connectionPragmas run on every new connection the driver opens. They belong in the DSN rather
// than in a one-off db.Exec: database/sql may replace a connection at any time (for example after
// a driver error), and a replacement would otherwise silently come up with foreign keys off and no
// busy timeout.
var connectionPragmas = []string{
	"busy_timeout(5000)",
	"foreign_keys(1)",
	"journal_mode(WAL)",
	"synchronous(NORMAL)",
}

// withConnectionPragmas appends the per-connection pragmas to a file-backed DSN. In-memory
// databases are left untouched: each connection to them is a separate database anyway.
func withConnectionPragmas(dbPath string) string {
	if _, ok := fileBackedPath(dbPath); !ok {
		return dbPath
	}
	sep := "?"
	if strings.Contains(dbPath, "?") {
		sep = "&"
	}
	var b strings.Builder
	b.WriteString(dbPath)
	for i, p := range connectionPragmas {
		if i == 0 {
			b.WriteString(sep)
		} else {
			b.WriteString("&")
		}
		b.WriteString("_pragma=")
		b.WriteString(p)
	}
	return b.String()
}

// Open initializes the SQLite WAL database at dbPath and applies any pending embedded migrations.
func Open(dbPath string) (*Store, error) {
	if p, ok := fileBackedPath(dbPath); ok {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, fmt.Errorf("create store dir: %w", err)
		}
	}

	db, err := sql.Open("sqlite", withConnectionPragmas(dbPath))
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dbPath, err)
	}
	// A single write connection eliminates SQLITE_BUSY across concurrent goroutines.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply %s: %w", p, err)
		}
	}

	if err := applyMigrations(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	st := &Store{db: db, read: db, telemetryRead: db, dbPath: dbPath}
	if _, ok := fileBackedPath(dbPath); ok {
		if st.read, err = openReadPool(dbPath, controlReadConns); err != nil {
			_ = db.Close()
			return nil, err
		}
		if st.telemetryRead, err = openReadPool(dbPath, telemetryReadConns); err != nil {
			_ = st.read.Close()
			_ = db.Close()
			return nil, err
		}
	}
	return st, nil
}

func openReadPool(dbPath string, conns int) (*sql.DB, error) {
	pool, err := sql.Open("sqlite", withConnectionPragmas(dbPath)+"&_pragma=query_only(1)")
	if err != nil {
		return nil, fmt.Errorf("open sqlite read pool %q: %w", dbPath, err)
	}
	pool.SetMaxOpenConns(conns)
	pool.SetMaxIdleConns(conns)
	return pool, nil
}

// Close closes the underlying SQLite connections.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	var errs []error
	if s.read != s.db {
		errs = append(errs, s.read.Close(), s.telemetryRead.Close())
	}
	return errors.Join(append(errs, s.db.Close())...)
}

func applyMigrations(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY,
		applied_at INTEGER NOT NULL
	);`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}

	var versions []string
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".sql" {
			versions = append(versions, entry.Name())
		}
	}
	sort.Strings(versions)

	for _, ver := range versions {
		var exists int
		err := db.QueryRow("SELECT 1 FROM schema_migrations WHERE version = ?", ver).Scan(&exists)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check migration %s: %w", ver, err)
		}

		sqlBytes, err := migrationsFS.ReadFile("migrations/" + ver)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", ver, err)
		}

		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", ver, err)
		}
		if _, err := tx.Exec(string(sqlBytes)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("exec migration %s: %w", ver, err)
		}
		if _, err := tx.Exec("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)", ver, time.Now().Unix()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %s: %w", ver, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", ver, err)
		}
	}
	return nil
}

// GetMeta retrieves a node_meta key-value entry.
func (s *Store) GetMeta(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.read.QueryRowContext(ctx, "SELECT value FROM node_meta WHERE key = ?", key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get meta %q: %w", key, err)
	}
	return val, true, nil
}

// SetMeta inserts or updates a node_meta key-value entry.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO node_meta (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value,
	)
	if err != nil {
		return fmt.Errorf("set meta %q: %w", key, err)
	}
	return nil
}

// NextLamport atomically increments and returns the local Lamport clock.
func (s *Store) NextLamport(ctx context.Context) (int64, error) {
	return s.bumpLamport(ctx, 0)
}

// AdvanceLamport atomically advances the local Lamport clock past max(local, remote).
func (s *Store) AdvanceLamport(ctx context.Context, remote int64) (int64, error) {
	return s.bumpLamport(ctx, remote)
}

func (s *Store) bumpLamport(ctx context.Context, minRemote int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin lamport tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	next, err := bumpLamportTx(ctx, tx, minRemote)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit lamport clock: %w", err)
	}
	return next, nil
}

func bumpLamportTx(ctx context.Context, tx *sql.Tx, minRemote int64) (int64, error) {
	var cur int64
	var raw string
	err := tx.QueryRowContext(ctx, "SELECT value FROM node_meta WHERE key = ?", lamportMetaKey).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read lamport clock: %w", err)
	}
	if err == nil {
		parsed, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil {
			return 0, fmt.Errorf("parse lamport clock %q: %w", raw, parseErr)
		}
		cur = parsed
	}

	if minRemote > maxLamportValue || minRemote < 0 {
		return 0, fmt.Errorf("%w: %d", ErrLamportOutOfRange, minRemote)
	}
	if minRemote > cur {
		cur = minRemote
	}
	if cur >= maxLamportValue {
		return 0, fmt.Errorf("%w: local clock %d", ErrLamportOutOfRange, cur)
	}
	next := cur + 1

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO node_meta (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		lamportMetaKey, strconv.FormatInt(next, 10),
	); err != nil {
		return 0, fmt.Errorf("write lamport clock: %w", err)
	}
	return next, nil
}

// UpsertPeer inserts or replaces a peer record in the cluster roster.
func (s *Store) UpsertPeer(ctx context.Context, p Peer) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO peers (
			node_id, name, advertise_addr, role, edge_version, status,
			last_seen_at, applied_policy_version, target_policy_version,
			updated_lamport, updated_by, deleted
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			name = excluded.name,
			advertise_addr = excluded.advertise_addr,
			role = excluded.role,
			edge_version = excluded.edge_version,
			status = excluded.status,
			last_seen_at = excluded.last_seen_at,
			applied_policy_version = excluded.applied_policy_version,
			target_policy_version = excluded.target_policy_version,
			updated_lamport = excluded.updated_lamport,
			updated_by = excluded.updated_by,
			deleted = excluded.deleted`,
		p.NodeID, p.Name, p.AdvertiseAddr, p.Role, p.EdgeVersion, p.Status,
		p.LastSeenAt, p.AppliedPolicyVersion, p.TargetPolicyVersion,
		p.UpdatedLamport, p.UpdatedBy, boolToInt(p.Deleted),
	)
	if err != nil {
		return fmt.Errorf("upsert peer %q: %w", p.NodeID, err)
	}
	return nil
}

// PinPeerCert records certSHA256 as the certificate fingerprint of nodeID if none is pinned yet
// (trust on first use) and returns the fingerprint that is pinned afterwards. An existing pin is
// never replaced, so callers compare the returned value with the certificate they just saw.
func (s *Store) PinPeerCert(ctx context.Context, nodeID, certSHA256 string) (string, error) {
	// Every peer request checks its pin; only the first contact has to wait for the write connection.
	var existing string
	err := s.read.QueryRowContext(ctx,
		`SELECT cert_sha256 FROM peer_cert_pins WHERE node_id = ?`, nodeID,
	).Scan(&existing)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read peer cert pin %q: %w", nodeID, err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO peer_cert_pins (node_id, cert_sha256, pinned_at) VALUES (?, ?, ?)`,
		nodeID, certSHA256, time.Now().Unix(),
	); err != nil {
		return "", fmt.Errorf("pin peer cert %q: %w", nodeID, err)
	}
	var pinned string
	if err := s.db.QueryRowContext(ctx,
		`SELECT cert_sha256 FROM peer_cert_pins WHERE node_id = ?`, nodeID,
	).Scan(&pinned); err != nil {
		return "", fmt.Errorf("read peer cert pin %q: %w", nodeID, err)
	}
	return pinned, nil
}

// DeletePeerCertPin forgets the pinned certificate of nodeID.
func (s *Store) DeletePeerCertPin(ctx context.Context, nodeID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM peer_cert_pins WHERE node_id = ?`, nodeID); err != nil {
		return fmt.Errorf("delete peer cert pin %q: %w", nodeID, err)
	}
	return nil
}

// GetPeer retrieves a peer by node ID.
func (s *Store) GetPeer(ctx context.Context, nodeID string) (Peer, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT node_id, name, advertise_addr, role, edge_version, status,
			last_seen_at, applied_policy_version, target_policy_version,
			updated_lamport, updated_by, deleted
		 FROM peers WHERE node_id = ?`,
		nodeID,
	)
	p, err := scanPeer(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Peer{}, ErrNotFound
		}
		return Peer{}, fmt.Errorf("get peer %q: %w", nodeID, err)
	}
	return p, nil
}

// ListPeers returns cluster peers, optionally including soft-deleted tombstones.
func (s *Store) ListPeers(ctx context.Context, includeDeleted bool) ([]Peer, error) {
	query := `SELECT node_id, name, advertise_addr, role, edge_version, status,
		last_seen_at, applied_policy_version, target_policy_version,
		updated_lamport, updated_by, deleted
	 FROM peers`
	if !includeDeleted {
		query += " WHERE deleted = 0"
	}
	query += " ORDER BY node_id ASC"

	rows, err := s.read.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list peers: %w", err)
	}
	defer rows.Close()

	peers := make([]Peer, 0)
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, fmt.Errorf("scan peer: %w", err)
		}
		peers = append(peers, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate peers: %w", err)
	}
	return peers, nil
}

// UpdatePeerHeartbeat updates local liveness and applied-policy telemetry for an existing peer.
func (s *Store) UpdatePeerHeartbeat(ctx context.Context, nodeID, status, edgeVersion string, appliedPolicyVer, seenAt int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE peers
		 SET status = ?, edge_version = ?, applied_policy_version = ?, last_seen_at = ?
		 WHERE node_id = ?`,
		status, edgeVersion, appliedPolicyVer, seenAt, nodeID,
	)
	if err != nil {
		return fmt.Errorf("update peer heartbeat %q: %w", nodeID, err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("peer heartbeat rows affected %q: %w", nodeID, err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// UpsertUser inserts or updates a cluster RBAC user.
func (s *Store) UpsertUser(ctx context.Context, u User) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users (
			id, username, password_hash, role, disabled, updated_lamport, updated_by, deleted, token_epoch, totp_secret, totp_enabled
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			username = excluded.username,
			password_hash = excluded.password_hash,
			role = excluded.role,
			disabled = excluded.disabled,
			updated_lamport = excluded.updated_lamport,
			updated_by = excluded.updated_by,
			deleted = excluded.deleted,
			token_epoch = MAX(users.token_epoch, excluded.token_epoch),
			totp_secret = excluded.totp_secret,
			totp_enabled = excluded.totp_enabled`,
		u.ID, u.Username, u.PasswordHash, u.Role,
		boolToInt(u.Disabled), u.UpdatedLamport, u.UpdatedBy, boolToInt(u.Deleted), u.TokenEpoch,
		u.TOTPSecret, boolToInt(u.TOTPEnabled),
	)
	if err != nil {
		return fmt.Errorf("upsert user %q: %w", u.ID, err)
	}
	return nil
}

// BumpUserTokenEpoch raises the user's session epoch by one and returns the new value. It leaves
// updated_lamport and updated_by alone: the epoch is merged with max() rather than last-writer-wins,
// so a logout cannot overwrite (or be overwritten by) a concurrent password or role change.
func (s *Store) BumpUserTokenEpoch(ctx context.Context, userID string) (int64, error) {
	var epoch int64
	err := s.db.QueryRowContext(ctx,
		`UPDATE users SET token_epoch = token_epoch + 1 WHERE id = ? AND deleted = 0 RETURNING token_epoch`,
		userID,
	).Scan(&epoch)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("bump token epoch for user %q: %w", userID, err)
	}
	return epoch, nil
}

// RaiseUserTokenEpoch sets the user's session epoch to epoch if that is higher than the stored
// value and reports whether anything changed. It is how a replicated logout reaches this node.
func (s *Store) RaiseUserTokenEpoch(ctx context.Context, userID string, epoch int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET token_epoch = ? WHERE id = ? AND token_epoch < ?`, epoch, userID, epoch)
	if err != nil {
		return false, fmt.Errorf("raise token epoch for user %q: %w", userID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("token epoch rows affected %q: %w", userID, err)
	}
	return n > 0, nil
}

// GetUserByUsername fetches a user by unique username.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, error) {
	return s.getUserBy(ctx, "username", username)
}

// GetUserByID fetches a user by ID.
func (s *Store) GetUserByID(ctx context.Context, id string) (User, error) {
	return s.getUserBy(ctx, "id", id)
}

func (s *Store) getUserBy(ctx context.Context, col, val string) (User, error) {
	query := fmt.Sprintf(
		`SELECT id, username, password_hash, role, disabled, updated_lamport, updated_by, deleted, token_epoch, totp_secret, totp_enabled
		 FROM users WHERE %s = ?`,
		col,
	)
	u, err := scanUser(s.read.QueryRowContext(ctx, query, val))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("get user by %s: %w", col, err)
	}
	return u, nil
}

// ListUsers returns cluster users, optionally including soft-deleted tombstones.
func (s *Store) ListUsers(ctx context.Context, includeDeleted bool) ([]User, error) {
	query := `SELECT id, username, password_hash, role, disabled, updated_lamport, updated_by, deleted, token_epoch, totp_secret, totp_enabled FROM users`
	if !includeDeleted {
		query += " WHERE deleted = 0"
	}
	query += " ORDER BY id ASC"

	rows, err := s.read.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	users := make([]User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate users: %w", err)
	}
	return users, nil
}

// CountActiveUsers counts non-deleted users (WHERE deleted = 0).
func (s *Store) CountActiveUsers(ctx context.Context) (int, error) {
	var count int
	if err := s.read.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE deleted = 0").Scan(&count); err != nil {
		return 0, fmt.Errorf("count active users: %w", err)
	}
	return count, nil
}

// CountActiveAdmins counts enabled, non-deleted admin users.
func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var count int
	if err := s.read.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM users WHERE role = 'admin' AND deleted = 0 AND disabled = 0",
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("count active admins: %w", err)
	}
	return count, nil
}

// CreateJoinToken persists a new bootstrap join token.
func (s *Store) CreateJoinToken(ctx context.Context, tok JoinToken) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO join_tokens (
			id, secret_hash, created_by, created_at, expires_at, max_uses, used_count, revoked
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		tok.ID, tok.SecretHash, tok.CreatedBy, tok.CreatedAt, tok.ExpiresAt,
		tok.MaxUses, tok.UsedCount, boolToInt(tok.Revoked),
	)
	if err != nil {
		return fmt.Errorf("create join token %q: %w", tok.ID, err)
	}
	return nil
}

// ListJoinTokens returns all join tokens ordered newest first.
func (s *Store) ListJoinTokens(ctx context.Context) ([]JoinToken, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT id, secret_hash, created_by, created_at, expires_at, max_uses, used_count, revoked
		 FROM join_tokens ORDER BY created_at DESC, id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list join tokens: %w", err)
	}
	defer rows.Close()

	tokens := make([]JoinToken, 0)
	for rows.Next() {
		tok, err := scanJoinToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan join token: %w", err)
		}
		tokens = append(tokens, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate join tokens: %w", err)
	}
	return tokens, nil
}

// RevokeJoinToken marks a join token as revoked.
func (s *Store) RevokeJoinToken(ctx context.Context, tokenID string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE join_tokens SET revoked = 1 WHERE id = ?", tokenID)
	if err != nil {
		return fmt.Errorf("revoke join token %q: %w", tokenID, err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke join token rows affected %q: %w", tokenID, err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumeJoinToken atomically validates and consumes one use of a join token.
func (s *Store) ConsumeJoinToken(ctx context.Context, tokenID, secretHash string, nowUnix int64) (*JoinToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin consume join token tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE join_tokens
		 SET used_count = used_count + 1
		 WHERE id = ? AND secret_hash = ? AND revoked = 0 AND expires_at > ? AND used_count < max_uses`,
		tokenID, secretHash, nowUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("consume join token %q: %w", tokenID, err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("consume join token rows affected %q: %w", tokenID, err)
	}
	if rows != 1 {
		return nil, ErrInvalidJoinToken
	}

	tok, err := scanJoinToken(tx.QueryRowContext(ctx,
		`SELECT id, secret_hash, created_by, created_at, expires_at, max_uses, used_count, revoked
		 FROM join_tokens WHERE id = ?`,
		tokenID,
	))
	if err != nil {
		return nil, fmt.Errorf("reload consumed join token %q: %w", tokenID, err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit consume join token %q: %w", tokenID, err)
	}
	return &tok, nil
}

// UpsertClusterPolicy inserts or updates a versioned cluster policy entry.
func (s *Store) UpsertClusterPolicy(ctx context.Context, p ClusterPolicy) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO cluster_policies (key, payload_json, version, updated_lamport, updated_by)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
			payload_json = excluded.payload_json,
			version = excluded.version,
			updated_lamport = excluded.updated_lamport,
			updated_by = excluded.updated_by`,
		p.Key, p.PayloadJSON, p.Version, p.UpdatedLamport, p.UpdatedBy,
	)
	if err != nil {
		return fmt.Errorf("upsert cluster policy %q: %w", p.Key, err)
	}
	return nil
}

// ApplyPolicyTransform atomically reads an existing cluster policy row, invokes transform
// to produce the next payload_json, bumps version to max(version)+1 and the Lamport clock
// within the same SQLite transaction, and persists the updated policy.
// If transform returns ErrPolicyUnchanged, the existing policy (or zero value with Key set)
// is returned without writing or bumping versions.
func (s *Store) ApplyPolicyTransform(
	ctx context.Context,
	key, actorNodeID string,
	transform func(existing *ClusterPolicy) (string, error),
) (ClusterPolicy, error) {
	if transform == nil {
		return ClusterPolicy{}, errors.New("store: policy transform function must not be nil")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ClusterPolicy{}, fmt.Errorf("begin policy tx %q: %w", key, err)
	}
	defer func() { _ = tx.Rollback() }()

	var existing ClusterPolicy
	var existingPtr *ClusterPolicy
	err = tx.QueryRowContext(ctx,
		`SELECT key, payload_json, version, updated_lamport, updated_by
		 FROM cluster_policies WHERE key = ?`,
		key,
	).Scan(&existing.Key, &existing.PayloadJSON, &existing.Version, &existing.UpdatedLamport, &existing.UpdatedBy)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return ClusterPolicy{}, fmt.Errorf("read cluster policy %q: %w", key, err)
		}
	} else {
		existingPtr = &existing
	}

	nextPayload, err := transform(existingPtr)
	if err != nil {
		if errors.Is(err, ErrPolicyUnchanged) {
			if existingPtr != nil {
				return existing, nil
			}
			return ClusterPolicy{Key: key}, nil
		}
		return ClusterPolicy{}, err
	}

	var maxVer int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM cluster_policies").Scan(&maxVer); err != nil {
		return ClusterPolicy{}, fmt.Errorf("max target policy version: %w", err)
	}

	lamport, err := bumpLamportTx(ctx, tx, 0)
	if err != nil {
		return ClusterPolicy{}, err
	}

	pol := ClusterPolicy{
		Key:            key,
		PayloadJSON:    nextPayload,
		Version:        maxVer + 1,
		UpdatedLamport: lamport,
		UpdatedBy:      actorNodeID,
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO cluster_policies (key, payload_json, version, updated_lamport, updated_by)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
			payload_json = excluded.payload_json,
			version = excluded.version,
			updated_lamport = excluded.updated_lamport,
			updated_by = excluded.updated_by`,
		pol.Key, pol.PayloadJSON, pol.Version, pol.UpdatedLamport, pol.UpdatedBy,
	); err != nil {
		return ClusterPolicy{}, fmt.Errorf("upsert cluster policy %q: %w", key, err)
	}

	if err := tx.Commit(); err != nil {
		return ClusterPolicy{}, fmt.Errorf("commit cluster policy %q: %w", key, err)
	}
	return pol, nil
}

// GetClusterPolicy retrieves a cluster policy by key.
func (s *Store) GetClusterPolicy(ctx context.Context, key string) (ClusterPolicy, error) {
	var p ClusterPolicy
	err := s.read.QueryRowContext(ctx,
		`SELECT key, payload_json, version, updated_lamport, updated_by
		 FROM cluster_policies WHERE key = ?`,
		key,
	).Scan(&p.Key, &p.PayloadJSON, &p.Version, &p.UpdatedLamport, &p.UpdatedBy)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ClusterPolicy{}, ErrNotFound
		}
		return ClusterPolicy{}, fmt.Errorf("get cluster policy %q: %w", key, err)
	}
	return p, nil
}

// ListClusterPolicies returns all stored cluster policies ordered by key.
func (s *Store) ListClusterPolicies(ctx context.Context) ([]ClusterPolicy, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT key, payload_json, version, updated_lamport, updated_by
		 FROM cluster_policies ORDER BY key ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list cluster policies: %w", err)
	}
	defer rows.Close()

	policies := make([]ClusterPolicy, 0)
	for rows.Next() {
		var p ClusterPolicy
		if err := rows.Scan(&p.Key, &p.PayloadJSON, &p.Version, &p.UpdatedLamport, &p.UpdatedBy); err != nil {
			return nil, fmt.Errorf("scan cluster policy: %w", err)
		}
		policies = append(policies, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cluster policies: %w", err)
	}
	return policies, nil
}

// MaxTargetPolicyVersion returns the highest policy version across cluster_policies, or 0 if empty.
func (s *Store) MaxTargetPolicyVersion(ctx context.Context) (int64, error) {
	var maxVer int64
	if err := s.read.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM cluster_policies").Scan(&maxVer); err != nil {
		return 0, fmt.Errorf("max target policy version: %w", err)
	}
	return maxVer, nil
}

// InsertAuditLog inserts an audit log entry idempotently (ignoring duplicate IDs).
func (s *Store) InsertAuditLog(ctx context.Context, entry AuditLog) error {
	detail := entry.DetailJSON
	if detail == "" {
		detail = "{}"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO audit_logs (
			id, ts, actor, actor_role, node_id, action, target, detail_json, origin_node_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.TS, entry.Actor, entry.ActorRole, entry.NodeID,
		entry.Action, entry.Target, detail, entry.OriginNodeID,
	)
	if err != nil {
		return fmt.Errorf("insert audit log %q: %w", entry.ID, err)
	}
	return nil
}

// ListAuditLogs returns recent audit logs ordered newest first, capped at limit (default 100 if <= 0).
func (s *Store) ListAuditLogs(ctx context.Context, limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.read.QueryContext(ctx,
		`SELECT id, ts, actor, actor_role, node_id, action, target, detail_json, origin_node_id
		 FROM audit_logs ORDER BY ts DESC, id ASC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list audit logs: %w", err)
	}
	defer rows.Close()

	logs := make([]AuditLog, 0)
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(&l.ID, &l.TS, &l.Actor, &l.ActorRole, &l.NodeID, &l.Action, &l.Target, &l.DetailJSON, &l.OriginNodeID); err != nil {
			return nil, fmt.Errorf("scan audit log: %w", err)
		}
		logs = append(logs, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit logs: %w", err)
	}
	return logs, nil
}

// ExportGossipState exports full cluster state including peer/user tombstones for join and gossip sync.
// GetJWTSecretRecord returns the current shared session secret with its rotation generation.
func (s *Store) GetJWTSecretRecord(ctx context.Context) (JWTSecretRecord, error) {
	secret, _, err := s.GetMeta(ctx, "jwt_secret")
	if err != nil {
		return JWTSecretRecord{}, err
	}
	genRaw, _, err := s.GetMeta(ctx, "jwt_secret_generation")
	if err != nil {
		return JWTSecretRecord{}, err
	}
	by, _, err := s.GetMeta(ctx, "jwt_secret_updated_by")
	if err != nil {
		return JWTSecretRecord{}, err
	}
	var gen int64
	if strings.TrimSpace(genRaw) != "" {
		if gen, err = strconv.ParseInt(strings.TrimSpace(genRaw), 10, 64); err != nil {
			return JWTSecretRecord{}, fmt.Errorf("parse jwt_secret_generation %q: %w", genRaw, err)
		}
	}
	return JWTSecretRecord{Secret: secret, Generation: gen, UpdatedBy: by}, nil
}

// SetJWTSecretRecord persists the shared session secret and its rotation generation.
func (s *Store) SetJWTSecretRecord(ctx context.Context, rec JWTSecretRecord) error {
	for k, v := range map[string]string{
		"jwt_secret":            rec.Secret,
		"jwt_secret_generation": strconv.FormatInt(rec.Generation, 10),
		"jwt_secret_updated_by": rec.UpdatedBy,
	} {
		if err := s.SetMeta(ctx, k, v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ExportGossipState(ctx context.Context, auditLimit int) (GossipState, error) {
	peers, err := s.ListPeers(ctx, true)
	if err != nil {
		return GossipState{}, err
	}
	users, err := s.ListUsers(ctx, true)
	if err != nil {
		return GossipState{}, err
	}
	policies, err := s.ListClusterPolicies(ctx)
	if err != nil {
		return GossipState{}, err
	}
	logs := make([]AuditLog, 0)
	if auditLimit > 0 {
		logs, err = s.ListAuditLogs(ctx, auditLimit)
		if err != nil {
			return GossipState{}, err
		}
	}
	state := GossipState{
		Peers:     peers,
		Users:     users,
		Policies:  policies,
		AuditLogs: logs,
	}
	// Only a rotated secret is replicated; the original one never rides along with gossip.
	rec, err := s.GetJWTSecretRecord(ctx)
	if err != nil {
		return GossipState{}, err
	}
	if rec.Generation > 0 && rec.Secret != "" {
		state.JWTSecret = &rec
	}
	return state, nil
}

const defaultUnboundSnapshotRetention = 50

// UpsertKomdigiSyncState inserts or updates the Komdigi RPZ sync state for a zone.
func (s *Store) UpsertKomdigiSyncState(ctx context.Context, st KomdigiSyncState) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO komdigi_sync_state (
			zone, soa_serial, domain_count, last_sync_at, last_sync_mode,
			source_node_id, last_error, bundle_sha256
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(zone) DO UPDATE SET
			soa_serial = excluded.soa_serial,
			domain_count = excluded.domain_count,
			last_sync_at = excluded.last_sync_at,
			last_sync_mode = excluded.last_sync_mode,
			source_node_id = excluded.source_node_id,
			last_error = excluded.last_error,
			bundle_sha256 = excluded.bundle_sha256`,
		st.Zone, int64(st.SOASerial), st.DomainCount, st.LastSyncAt,
		st.LastSyncMode, st.SourceNodeID, st.LastError, st.BundleSHA256,
	)
	if err != nil {
		return fmt.Errorf("upsert komdigi sync state %q: %w", st.Zone, err)
	}
	return nil
}

// GetKomdigiSyncState retrieves the Komdigi RPZ sync state for a zone.
func (s *Store) GetKomdigiSyncState(ctx context.Context, zone string) (KomdigiSyncState, error) {
	var st KomdigiSyncState
	var serial int64
	err := s.read.QueryRowContext(ctx,
		`SELECT zone, soa_serial, domain_count, last_sync_at, last_sync_mode,
			source_node_id, last_error, bundle_sha256
		 FROM komdigi_sync_state WHERE zone = ?`,
		zone,
	).Scan(
		&st.Zone, &serial, &st.DomainCount, &st.LastSyncAt,
		&st.LastSyncMode, &st.SourceNodeID, &st.LastError, &st.BundleSHA256,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return KomdigiSyncState{}, ErrNotFound
		}
		return KomdigiSyncState{}, fmt.Errorf("get komdigi sync state %q: %w", zone, err)
	}
	st.SOASerial = uint32(serial)
	return st, nil
}

// InsertUnboundSnapshot stores an Unbound configuration snapshot and prunes older rows beyond maxKeep (default 50).
func (s *Store) InsertUnboundSnapshot(ctx context.Context, snap UnboundSnapshot, maxKeep int) error {
	if maxKeep <= 0 {
		maxKeep = defaultUnboundSnapshotRetention
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert unbound snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO unbound_snapshots (id, created_at, created_by, config_text, note)
		 VALUES (?, ?, ?, ?, ?)`,
		snap.ID, snap.CreatedAt, snap.CreatedBy, snap.ConfigText, snap.Note,
	); err != nil {
		return fmt.Errorf("insert unbound snapshot %q: %w", snap.ID, err)
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM unbound_snapshots
		 WHERE id NOT IN (
			SELECT id FROM unbound_snapshots
			ORDER BY created_at DESC, id DESC
			LIMIT ?
		 )`,
		maxKeep,
	); err != nil {
		return fmt.Errorf("prune unbound snapshots: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit insert unbound snapshot %q: %w", snap.ID, err)
	}
	return nil
}

// ListUnboundSnapshots returns Unbound snapshots ordered newest first, capped at limit (default 50 if <= 0).
func (s *Store) ListUnboundSnapshots(ctx context.Context, limit int) ([]UnboundSnapshot, error) {
	if limit <= 0 {
		limit = defaultUnboundSnapshotRetention
	}
	rows, err := s.read.QueryContext(ctx,
		`SELECT id, created_at, created_by, config_text, note
		 FROM unbound_snapshots
		 ORDER BY created_at DESC, id DESC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list unbound snapshots: %w", err)
	}
	defer rows.Close()

	snaps := make([]UnboundSnapshot, 0)
	for rows.Next() {
		var snap UnboundSnapshot
		if err := rows.Scan(&snap.ID, &snap.CreatedAt, &snap.CreatedBy, &snap.ConfigText, &snap.Note); err != nil {
			return nil, fmt.Errorf("scan unbound snapshot: %w", err)
		}
		snaps = append(snaps, snap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate unbound snapshots: %w", err)
	}
	return snaps, nil
}

// GetUnboundSnapshot retrieves a single Unbound snapshot by ID.
func (s *Store) GetUnboundSnapshot(ctx context.Context, id string) (UnboundSnapshot, error) {
	var snap UnboundSnapshot
	err := s.read.QueryRowContext(ctx,
		`SELECT id, created_at, created_by, config_text, note
		 FROM unbound_snapshots WHERE id = ?`,
		id,
	).Scan(&snap.ID, &snap.CreatedAt, &snap.CreatedBy, &snap.ConfigText, &snap.Note)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UnboundSnapshot{}, ErrNotFound
		}
		return UnboundSnapshot{}, fmt.Errorf("get unbound snapshot %q: %w", id, err)
	}
	return snap, nil
}

func scanPeer(sc rowScanner) (Peer, error) {
	var p Peer
	var deletedInt int
	err := sc.Scan(
		&p.NodeID, &p.Name, &p.AdvertiseAddr, &p.Role, &p.EdgeVersion, &p.Status,
		&p.LastSeenAt, &p.AppliedPolicyVersion, &p.TargetPolicyVersion,
		&p.UpdatedLamport, &p.UpdatedBy, &deletedInt,
	)
	if err != nil {
		return Peer{}, err
	}
	p.Deleted = deletedInt != 0
	return p, nil
}

func scanUser(sc rowScanner) (User, error) {
	var u User
	var disabledInt, deletedInt, totpEnabledInt int
	err := sc.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.Role,
		&disabledInt, &u.UpdatedLamport, &u.UpdatedBy, &deletedInt, &u.TokenEpoch,
		&u.TOTPSecret, &totpEnabledInt,
	)
	if err != nil {
		return User{}, err
	}
	u.Disabled = disabledInt != 0
	u.Deleted = deletedInt != 0
	u.TOTPEnabled = totpEnabledInt != 0
	return u, nil
}

func scanJoinToken(sc rowScanner) (JoinToken, error) {
	var tok JoinToken
	var revokedInt int
	err := sc.Scan(
		&tok.ID, &tok.SecretHash, &tok.CreatedBy, &tok.CreatedAt, &tok.ExpiresAt,
		&tok.MaxUses, &tok.UsedCount, &revokedInt,
	)
	if err != nil {
		return JoinToken{}, err
	}
	tok.Revoked = revokedInt != 0
	return tok, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
