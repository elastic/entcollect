// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package jamf

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/elastic/entcollect"
	"github.com/elastic/entcollect/idset"
)

const (
	keySyncTime   = "jamf.cursor.last_sync"
	keyUpdateTime = "jamf.cursor.last_update"
)

// Provider syncs Jamf computer inventory via the entcollect.Provider interface.
type Provider struct {
	cfg    Config
	client *http.Client
}

var _ entcollect.Provider = (*Provider)(nil)

// New returns a Provider using a default HTTP client.
func New(cfg Config) *Provider {
	return NewWithClient(cfg, &http.Client{Timeout: 30 * time.Second})
}

// NewWithClient returns a Provider using the provided HTTP client. Intended
// for testing or custom transport configuration.
func NewWithClient(cfg Config, client *http.Client) *Provider {
	return &Provider{cfg: cfg, client: client}
}

// FullSync fetches the complete Jamf computer inventory and emits a document
// for each device. It updates the jamf.cursor.last_sync key in store.
func (p *Provider) FullSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger) error {
	return p.doSync(ctx, store, pub, log, keySyncTime)
}

// IncrementalSync fetches the complete Jamf computer inventory and emits a
// document for each device, updating jamf.cursor.last_update. Because the
// Jamf API has no time-filtered endpoint, this is identical to FullSync.
func (p *Provider) IncrementalSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger) error {
	return p.doSync(ctx, store, pub, log, keyUpdateTime)
}

func (p *Provider) doSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger, cursorKey string) error {
	tok, err := getToken(ctx, p.client, p.cfg.TenantID, p.cfg.Username, p.cfg.Password, log)
	if err != nil {
		return fmt.Errorf("jamf: get token: %w", err)
	}

	ids := idset.New(p.cfg.IDSetShards)
	if err := ids.Load(store); err != nil {
		return fmt.Errorf("jamf: load idset: %w", err)
	}

	now := time.Now().UTC()
	// The computers endpoint pages by offset, sorted by name by default.
	// A computer can be skipped when the inventory changes between pages,
	// or when computers with the same name come back in a different order
	// on each request, and a skipped computer would be reported deleted.
	// The sync fails if the count changes between pages, or if fewer
	// distinct records are read than the count. Records are told apart by
	// their Jamf record id, since two records can share a UDID. A change
	// that leaves the count the same, such as one computer added and
	// another removed between two pages, can still skip a computer.
	var (
		seen    = make(map[string]struct{})
		unkeyed int // Records with neither a record id nor a UDID.
		count   int
	)
	// token is called for each request attempt, so that a retry after a
	// long wait does not use a token that has expired.
	token := func(ctx context.Context) (Token, error) {
		if !tok.valid(p.cfg.TokenGrace) {
			var err error
			tok, err = getToken(ctx, p.client, p.cfg.TenantID, p.cfg.Username, p.cfg.Password, log)
			if err != nil {
				return Token{}, fmt.Errorf("refresh token: %w", err)
			}
		}
		return tok, nil
	}
	total := 0
	for page := 0; ; page++ {
		computers, err := getComputers(ctx, p.client, p.cfg.TenantID, token, page, p.cfg.PageSize, log)
		if err != nil {
			return fmt.Errorf("jamf: get computers page %d: %w", page, err)
		}
		if page == 0 {
			count = computers.TotalCount
		} else if computers.TotalCount != count {
			return fmt.Errorf("jamf: get computers page %d: computer count changed from %d to %d during the sync", page, count, computers.TotalCount)
		}

		for i, c := range computers.Results {
			switch {
			case computers.recordIDs[i] != "":
				seen["id:"+computers.recordIDs[i]] = struct{}{}
			case c.UDID != nil:
				seen["udid:"+*c.UDID] = struct{}{}
			default:
				unkeyed++
			}
			if c.UDID == nil {
				log.Warn("skipping computer with missing UDID", "name", ptrStr(c.Name))
				continue
			}
			udid := *c.UDID
			ids.Add(udid)

			if err := pub(ctx, entcollect.Document{
				ID:        udid,
				Kind:      entcollect.KindDevice,
				Action:    deviceAction(ids, udid, c.IsManaged),
				Timestamp: now,
				Fields:    map[string]any{"jamf": c, "device.id": udid},
			}); err != nil {
				return fmt.Errorf("jamf: publish: %w", err)
			}
		}

		total += len(computers.Results)
		if len(computers.Results) == 0 && total < computers.TotalCount {
			// Stopping here would report the devices not read as deleted.
			return fmt.Errorf("jamf: get computers page %d: no computers after %d of %d", page, total, computers.TotalCount)
		}
		if len(computers.Results) == 0 || total >= computers.TotalCount {
			break
		}
	}
	if n := len(seen) + unkeyed; n < count {
		return fmt.Errorf("jamf: read %d distinct computers of %d; paging skipped some", n, count)
	}

	if err := ids.CheckNotEmptied(); err != nil {
		return fmt.Errorf("jamf: devices: %w", err)
	}
	for _, udid := range ids.Missing() {
		if err := pub(ctx, entcollect.Document{
			ID:        udid,
			Kind:      entcollect.KindDevice,
			Action:    entcollect.ActionDeleted,
			Timestamp: now,
			Fields:    map[string]any{"device.id": udid},
		}); err != nil {
			return fmt.Errorf("jamf: publish deletion: %w", err)
		}
	}

	if err := ids.Save(store); err != nil {
		return fmt.Errorf("jamf: save idset: %w", err)
	}
	if err := store.Set(cursorKey, now); err != nil {
		return fmt.Errorf("jamf: set cursor: %w", err)
	}
	return nil
}

// deviceAction determines the lifecycle action for a device. Unmanaged devices
// (isManaged nil or false) are ActionDeleted. Previously-seen managed devices
// are ActionModified; new ones are ActionDiscovered.
//
// The nil check for isManaged fixes a nil-pointer dereference in the legacy
// beats provider, which used `c.IsManaged != nil` (should be `== nil`).
func deviceAction(ids *idset.Set, udid string, isManaged *bool) entcollect.Action {
	if isManaged == nil || !*isManaged {
		return entcollect.ActionDeleted
	}
	if ids.WasPresent(udid) {
		return entcollect.ActionModified
	}
	return entcollect.ActionDiscovered
}

func ptrStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
