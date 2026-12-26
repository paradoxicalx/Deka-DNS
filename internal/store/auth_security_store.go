package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// CreateAPIToken persists a new hashed API token record.
func (s *Store) CreateAPIToken(ctx context.Context, tok APIToken) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (
			id, name, token_hash, prefix, role, created_by, created_at, expires_at, last_used_at, revoked
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tok.ID, tok.Name, tok.TokenHash, tok.Prefix, tok.Role, tok.CreatedBy,
		tok.CreatedAt, tok.ExpiresAt, tok.LastUsedAt, boolToInt(tok.Revoked),
	)
	if err != nil {
		return fmt.Errorf("create api token %q: %w", tok.ID, err)
	}
	return nil
}

// ListAPITokens returns all API token metadata ordered newest first.
func (s *Store) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT id, name, token_hash, prefix, role, created_by, created_at, expires_at, last_used_at, revoked
		 FROM api_tokens ORDER BY created_at DESC, id DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	defer rows.Close()

	out := make([]APIToken, 0)
	for rows.Next() {
		tok, err := scanAPIToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan api token: %w", err)
		}
		out = append(out, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate api tokens: %w", err)
	}
	return out, nil
}

// RevokeAPIToken marks an API token revoked by ID.
func (s *Store) RevokeAPIToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("revoke api token %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// LookupActiveAPITokenByHash returns a non-revoked, non-expired token matching tokenHash.
func (s *Store) LookupActiveAPITokenByHash(ctx context.Context, tokenHash string, nowUnix int64) (APIToken, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT id, name, token_hash, prefix, role, created_by, created_at, expires_at, last_used_at, revoked
		 FROM api_tokens
		 WHERE token_hash = ? AND revoked = 0 AND (expires_at = 0 OR expires_at > ?)`,
		tokenHash, nowUnix,
	)
	tok, err := scanAPIToken(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return APIToken{}, ErrNotFound
		}
		return APIToken{}, fmt.Errorf("lookup api token: %w", err)
	}
	return tok, nil
}

// TouchAPITokenLastUsed updates last_used_at without failing requests on transient DB lock.
func (s *Store) TouchAPITokenLastUsed(ctx context.Context, id string, nowUnix int64) {
	_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, nowUnix, id)
}

func scanAPIToken(sc rowScanner) (APIToken, error) {
	var tok APIToken
	var revokedInt int
	if err := sc.Scan(
		&tok.ID, &tok.Name, &tok.TokenHash, &tok.Prefix, &tok.Role, &tok.CreatedBy,
		&tok.CreatedAt, &tok.ExpiresAt, &tok.LastUsedAt, &revokedInt,
	); err != nil {
		return APIToken{}, err
	}
	tok.Revoked = revokedInt != 0
	return tok, nil
}
