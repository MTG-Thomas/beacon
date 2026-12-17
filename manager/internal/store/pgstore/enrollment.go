package pgstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MTG-Thomas/beacon/manager/internal/enroll"
)

var _ enroll.Store = (*Store)(nil)

func (s *Store) GetNetwork(ctx context.Context, id string) (enroll.Network, error) {
	var n enroll.Network
	err := s.pool.QueryRow(ctx, `
SELECT network_id, network_name, org_id FROM enroll_networks WHERE network_id = $1`, id).
		Scan(&n.ID, &n.Name, &n.OrgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return enroll.Network{}, enroll.ErrNotFound
	}
	return n, err
}

// UpsertNetwork may update the display name but never transfer ownership
// of a network or its issued key, including on a concurrent first insert.
func (s *Store) UpsertNetwork(ctx context.Context, n enroll.Network) error {
	if err := enroll.ValidateNetwork(n); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `
INSERT INTO enroll_networks (network_id, network_name, org_id) VALUES ($1, $2, $3)
ON CONFLICT (network_id) DO UPDATE SET network_name = EXCLUDED.network_name
WHERE enroll_networks.org_id = EXCLUDED.org_id`, n.ID, n.Name, n.OrgID)
	if err == nil && tag.RowsAffected() == 0 {
		return enroll.ErrInvalidOrg
	}
	return err
}

func (s *Store) DeleteNetwork(ctx context.Context, id string) error {
	// The foreign key in 003 revokes the access key in the same transaction.
	tag, err := s.pool.Exec(ctx, `DELETE FROM enroll_networks WHERE network_id = $1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return enroll.ErrNotFound
	}
	return err
}

func (s *Store) ListNetworks(ctx context.Context, org string) ([]enroll.Network, error) {
	rows, err := s.pool.Query(ctx, `
SELECT network_id, network_name, org_id FROM enroll_networks
WHERE $1 = '' OR org_id = $1 ORDER BY network_id COLLATE "C"`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]enroll.Network, 0)
	for rows.Next() {
		var n enroll.Network
		if err := rows.Scan(&n.ID, &n.Name, &n.OrgID); err != nil {
			return nil, err
		}
		result = append(result, n)
	}
	return result, rows.Err()
}

// Check both parts of the binding on read, including for databases restored
// from 003, which only checks the network ID in its foreign key.
const selectEnrollmentKey = `
SELECT key_id, network_id, org_id, created_by, secret_sha256,
       k.created_at, never_expires, last_used_at
FROM enroll_access_keys k JOIN enroll_networks USING (network_id, org_id)
`

func (s *Store) GetKey(ctx context.Context, keyID string) (enroll.KeyRecord, error) {
	return scanEnrollmentKey(s.pool.QueryRow(ctx, selectEnrollmentKey+"WHERE key_id = $1", keyID))
}

func (s *Store) GetKeyByNetwork(ctx context.Context, networkID string) (enroll.KeyRecord, error) {
	return scanEnrollmentKey(s.pool.QueryRow(ctx, selectEnrollmentKey+"WHERE network_id = $1", networkID))
}

func scanEnrollmentKey(row pgx.Row) (enroll.KeyRecord, error) {
	var k enroll.KeyRecord
	var hash []byte
	var used *time.Time
	err := row.Scan(&k.KeyID, &k.NetworkID, &k.OrgID, &k.CreatedBy, &hash, &k.CreatedAt, &k.NeverExpires, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return enroll.KeyRecord{}, enroll.ErrNotFound
	}
	if err != nil {
		return enroll.KeyRecord{}, err
	}
	if len(hash) != len(k.SecretHash) {
		return enroll.KeyRecord{}, errors.New("pgstore: invalid enrollment digest length")
	}
	copy(k.SecretHash[:], hash)
	k.CreatedAt = k.CreatedAt.UTC()
	if used != nil {
		k.LastUsedAt = used.UTC()
	}
	return k, nil
}

// PutKey only inserts. The network lock keeps a concurrent deletion from
// substituting another owner between validation and the foreign key check.
// A racing issuer must never get a success for a secret that was not stored.
func (s *Store) PutKey(ctx context.Context, k enroll.KeyRecord) error {
	if k.KeyID == "" || k.NetworkID == "" {
		return enroll.ErrInvalidNetwork
	}
	var used *time.Time
	if !k.LastUsedAt.IsZero() {
		used = &k.LastUsedAt
	}
	var owner *string
	var inserted bool
	err := s.pool.QueryRow(ctx, `
WITH binding AS (
    SELECT org_id FROM enroll_networks WHERE network_id = $2 FOR KEY SHARE
), issued AS (
    INSERT INTO enroll_access_keys (key_id, network_id, org_id, created_by,
                                    secret_sha256, created_at, never_expires, last_used_at)
    SELECT $1, $2, org_id, $4, $5, $6, $7, $8 FROM binding WHERE org_id = $3
    ON CONFLICT DO NOTHING RETURNING key_id
)
SELECT (SELECT org_id FROM binding), EXISTS (SELECT 1 FROM issued)`,
		k.KeyID, k.NetworkID, k.OrgID, k.CreatedBy, k.SecretHash[:], k.CreatedAt, k.NeverExpires, used).
		Scan(&owner, &inserted)
	if err != nil {
		return err
	}
	if owner == nil {
		return enroll.ErrNotFound
	}
	if *owner != k.OrgID {
		return enroll.ErrInvalidOrg
	}
	if !inserted {
		return enroll.ErrInvalidNetwork
	}
	return nil
}

func (s *Store) DeleteKeysForNetwork(ctx context.Context, networkID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM enroll_access_keys WHERE network_id = $1`, networkID)
	return err
}

func (s *Store) TouchKey(ctx context.Context, keyID string, at time.Time) error {
	// A delayed observation of a prior use must not rewind the watermark.
	tag, err := s.pool.Exec(ctx, `
UPDATE enroll_access_keys SET last_used_at = GREATEST(last_used_at, $2) WHERE key_id = $1`, keyID, at)
	if err == nil && tag.RowsAffected() == 0 {
		return enroll.ErrNotFound
	}
	return err
}
