package pgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

var _ fleet.Store = (*Store)(nil)

// RegisterFleet is all-or-nothing. A manifest can update a display name or
// transport, but cannot move a site or substitute a different device.
func (s *Store) RegisterFleet(ctx context.Context, devices []fleet.Device) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sites := map[string]string{}
	for _, d := range devices {
		if org, ok := sites[d.Site]; !ok {
			tag, err := tx.Exec(ctx, `
INSERT INTO enroll_networks(network_id,network_name,org_id) VALUES ($1,$2,$3)
ON CONFLICT (network_id) DO UPDATE SET network_name=EXCLUDED.network_name
WHERE enroll_networks.org_id=EXCLUDED.org_id`, d.Site, d.SiteName, d.Org)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fleet.ErrConflict
			}
			sites[d.Site] = d.Org
		} else if org != d.Org {
			return fleet.ErrConflict
		}
		tag, err := tx.Exec(ctx, `
INSERT INTO fleet_claims(site_id,target_id,serial,model,ip,protocol) VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (site_id,target_id) DO UPDATE SET ip=EXCLUDED.ip,protocol=EXCLUDED.protocol,
 sample=CASE WHEN fleet_claims.ip=EXCLUDED.ip AND fleet_claims.protocol=EXCLUDED.protocol THEN fleet_claims.sample END
WHERE fleet_claims.model=EXCLUDED.model AND fleet_claims.serial=EXCLUDED.serial`, d.Site, d.TargetID, d.Serial, d.Model, d.IP, d.Protocol)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fleet.ErrConflict
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) Samples(ctx context.Context, org string, detail fleet.Key) (map[fleet.Key]fleet.Sample, error) {
	rows, err := s.pool.Query(ctx, `
SELECT c.site_id, c.target_id, CASE WHEN $2='' THEN c.sample - 'Ports' ELSE c.sample END
FROM fleet_claims c JOIN enroll_networks n ON n.network_id=c.site_id
WHERE c.sample IS NOT NULL AND ($1='' OR n.org_id=$1)
AND ($2='' OR (c.site_id=$2 AND c.target_id=$3))`, org, detail.Site, detail.Target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[fleet.Key]fleet.Sample{}
	for rows.Next() {
		var k fleet.Key
		var v fleet.Sample
		var b []byte
		if err := rows.Scan(&k.Site, &k.Target, &b); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// Record serializes run IDs at the site. The snapshot, node, outbox event
// and receipt either commit together or remain unchanged.
func (s *Store) Record(ctx context.Context, d fleet.Device, run string, digest [32]byte, sample fleet.Sample) (fleet.Receipt, error) {
	var none fleet.Receipt
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return none, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var prior []byte
	err = tx.QueryRow(ctx, `
SELECT c.sample FROM enroll_networks n JOIN fleet_claims c ON c.site_id=n.network_id
WHERE n.network_id=$1 AND n.org_id=$2 AND c.target_id=$3 AND c.serial=$4 AND c.model=$5
AND c.ip=$6 AND c.protocol=$7 AND c.protocol<>'direct' FOR UPDATE OF n,c`,
		d.Site, d.Org, d.TargetID, d.Serial, d.Model, d.IP, d.Protocol).Scan(&prior)
	if errors.Is(err, pgx.ErrNoRows) {
		return none, fleet.ErrConflict
	}
	if err != nil {
		return none, err
	}
	var old []byte
	var eventID string
	err = tx.QueryRow(ctx, "SELECT digest,event_id FROM fleet_receipts WHERE site_id=$1 AND run_id=$2", d.Site, run).Scan(&old, &eventID)
	switch {
	case err == nil:
		if !bytes.Equal(old, digest[:]) {
			return none, fleet.ErrConflict
		}
		return fleet.Receipt{EventID: eventID, Duplicate: true}, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return none, err
	}
	if prior != nil {
		var v fleet.Sample
		if err := json.Unmarshal(prior, &v); err != nil {
			return none, err
		}
		if sample.ObservedAt.Before(v.ObservedAt) {
			return none, fleet.ErrSuperseded
		}
		if sample.ObservedAt.Equal(v.ObservedAt) {
			return none, fleet.ErrConflict
		}
	}
	obs := sample.Inventory(d)
	if err := obs.Validate(); err != nil {
		return none, err
	}
	ev, err := applyObservationTx(ctx, tx, obs)
	if err != nil {
		return none, err
	}
	data, err := json.Marshal(sample)
	if err != nil {
		return none, err
	}
	if _, err = tx.Exec(ctx, "UPDATE fleet_claims SET sample=$3::jsonb WHERE site_id=$1 AND target_id=$2", d.Site, d.TargetID, string(data)); err != nil {
		return none, err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO fleet_receipts(site_id,run_id,digest,event_id) VALUES ($1,$2,$3,$4)", d.Site, run, digest[:], ev.EventID); err != nil {
		return none, err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM fleet_receipts WHERE site_id=$1 AND created_at<now()-interval '24 hours'", d.Site); err != nil {
		return none, err
	}
	if err := tx.Commit(ctx); err != nil {
		return none, err
	}
	return fleet.Receipt{EventID: ev.EventID}, nil
}
