// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package jamf_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elastic/entcollect"
	"github.com/elastic/entcollect/idset"
	"github.com/elastic/entcollect/provider/jamf"
)

func TestFullSync_FirstRun(t *testing.T) {
	managed := boolPtr(true)
	fs := &fakeServer{
		computers: []jamf.Computer{
			{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: managed},
			{UDID: strPtr("bbb"), Name: strPtr("host-b"), IsManaged: managed},
		},
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)

	if len(docs) != 2 {
		t.Fatalf("got %d docs; want 2", len(docs))
	}
	for _, doc := range docs {
		if doc.Kind != entcollect.KindDevice {
			t.Errorf("doc %s Kind = %v; want KindDevice", doc.ID, doc.Kind)
		}
		if doc.Action != entcollect.ActionDiscovered {
			t.Errorf("doc %s Action = %v; want ActionDiscovered", doc.ID, doc.Action)
		}
		if doc.Fields["device.id"] != doc.ID {
			t.Errorf("doc %s device.id = %v; want %s", doc.ID, doc.Fields["device.id"], doc.ID)
		}
		if _, ok := doc.Fields["jamf"]; !ok {
			t.Errorf("doc %s missing jamf field", doc.ID)
		}
	}

	// Cursor must be written.
	var cursor time.Time
	if err := store.Get("jamf.cursor.last_sync", &cursor); err != nil {
		t.Errorf("get cursor: %v", err)
	}
	if cursor.IsZero() {
		t.Errorf("cursor is zero")
	}
}

func TestFullSync_SubsequentRun(t *testing.T) {
	managed := boolPtr(true)
	fs := &fakeServer{
		computers: []jamf.Computer{
			{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: managed},
		},
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()

	// First run establishes the IDset.
	collectDocs(t.Context(), t, p, store, true)

	// Second run: same device — should be Modified.
	docs := collectDocs(t.Context(), t, p, store, true)
	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1", len(docs))
	}
	if docs[0].Action != entcollect.ActionModified {
		t.Errorf("Action = %v; want ActionModified", docs[0].Action)
	}
}

func TestFullSync_UnmanagedDevice(t *testing.T) {
	unmanaged := boolPtr(false)
	fs := &fakeServer{
		computers: []jamf.Computer{
			{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: unmanaged},
		},
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)
	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1", len(docs))
	}
	if docs[0].Action != entcollect.ActionDeleted {
		t.Errorf("Action = %v; want ActionDeleted", docs[0].Action)
	}
}

func TestFullSync_NilIsManaged(t *testing.T) {
	fs := &fakeServer{
		computers: []jamf.Computer{
			{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: nil},
		},
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)
	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1", len(docs))
	}
	if docs[0].Action != entcollect.ActionDeleted {
		t.Errorf("Action = %v; want ActionDeleted (nil IsManaged must be treated as unmanaged)", docs[0].Action)
	}
}

func TestFullSync_AbsenceDeletion(t *testing.T) {
	managed := boolPtr(true)
	fs := &fakeServer{
		computers: []jamf.Computer{
			{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: managed},
			{UDID: strPtr("bbb"), Name: strPtr("host-b"), IsManaged: managed},
		},
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()

	// Run 1: establish both devices in IDset.
	collectDocs(t.Context(), t, p, store, true)

	// Run 2: host-b disappears from API response.
	fs.computers = []jamf.Computer{
		{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: managed},
	}

	docs := collectDocs(t.Context(), t, p, store, true)

	ids := make(map[string]entcollect.Action, len(docs))
	for _, d := range docs {
		ids[d.ID] = d.Action
	}

	if ids["aaa"] != entcollect.ActionModified {
		t.Errorf("aaa Action = %v; want ActionModified", ids["aaa"])
	}
	if ids["bbb"] != entcollect.ActionDeleted {
		t.Errorf("bbb Action = %v; want ActionDeleted (absent from API)", ids["bbb"])
	}
}

// TestFullSync_BadComputersResponse checks that a computers response that
// is empty, lacks totalCount or holds an error without a status fails the
// sync, and that no known device is reported deleted.
func TestFullSync_BadComputersResponse(t *testing.T) {
	for _, test := range []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "empty_object", body: `{}`, wantErr: "no totalCount"},
		{name: "no_total_count", body: `{"results":[{"udid":"aaa","isManaged":true}]}`, wantErr: "no totalCount"},
		{name: "error_without_status", body: `{"errors":[{"code":"X","description":"broken"}]}`, wantErr: "jamf api error: X: broken"},
		{name: "no_results", body: `{"totalCount":0,"results":[]}`, wantErr: idset.ErrEmptied.Error()},
	} {
		t.Run(test.name, func(t *testing.T) {
			managed := boolPtr(true)
			fs := &fakeServer{
				computers: []jamf.Computer{
					{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: managed},
					{UDID: strPtr("bbb"), Name: strPtr("host-b"), IsManaged: managed},
				},
			}
			p, _, _ := newTestProvider(t, fs)
			store := newMemStore()
			collectDocs(t.Context(), t, p, store, true)

			fs.rawComputers = test.body
			var deleted []string
			pub := func(_ context.Context, doc entcollect.Document) error {
				if doc.Action == entcollect.ActionDeleted {
					deleted = append(deleted, doc.ID)
				}
				return nil
			}
			err := p.FullSync(t.Context(), store, pub, slog.New(slog.NewTextHandler(newTestLogWriter(t), nil)))
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("FullSync error = %v; want one containing %q", err, test.wantErr)
			}
			if len(deleted) != 0 {
				t.Errorf("deleted %v; want none", deleted)
			}
		})
	}
}

// TestFullSync_LastDeviceRemoved checks that removing every device in
// steps works: once one device is left, a sync that finds none reports it
// deleted.
func TestFullSync_LastDeviceRemoved(t *testing.T) {
	managed := boolPtr(true)
	fs := &fakeServer{
		computers: []jamf.Computer{
			{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: managed},
			{UDID: strPtr("bbb"), Name: strPtr("host-b"), IsManaged: managed},
		},
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()
	collectDocs(t.Context(), t, p, store, true)

	fs.computers = fs.computers[:1]
	collectDocs(t.Context(), t, p, store, true)

	fs.computers = nil
	docs := collectDocs(t.Context(), t, p, store, true)
	if len(docs) != 1 || docs[0].ID != "aaa" || docs[0].Action != entcollect.ActionDeleted {
		t.Errorf("docs = %v; want aaa deleted", docs)
	}
}

// TestFullSync_EmptyErrorsList checks that a token or computers response
// with an empty errors list is not treated as an error.
func TestFullSync_EmptyErrorsList(t *testing.T) {
	for _, test := range []struct {
		name      string
		token     string
		computers string
	}{
		{
			name:  "token",
			token: `{"token":"test-token","expires":"2100-01-01T00:00:00Z","errors":[]}`,
		},
		{
			name:      "computers",
			computers: `{"totalCount":1,"results":[{"udid":"aaa","isManaged":true}],"errors":[]}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			fs := &fakeServer{
				computers:    []jamf.Computer{{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: boolPtr(true)}},
				rawToken:     test.token,
				rawComputers: test.computers,
			}
			p, _, _ := newTestProvider(t, fs)
			docs := collectDocs(t.Context(), t, p, newMemStore(), true)
			if len(docs) != 1 || docs[0].ID != "aaa" {
				t.Errorf("docs = %v; want one for aaa", docs)
			}
		})
	}
}

// TestFullSync_UnstablePaging checks that a listing in which the count
// changes between pages, or in which paging returns one record twice and
// skips another, fails the sync without reporting any deletion, and that
// two records sharing a UDID are not mistaken for a paging duplicate.
func TestFullSync_UnstablePaging(t *testing.T) {
	for _, test := range []struct {
		name    string
		pages   []string
		wantErr string // Empty if the sync should succeed.
	}{
		{
			name: "duplicate",
			pages: []string{
				`{"totalCount":4,"results":[{"id":"1","udid":"a","isManaged":true},{"id":"2","udid":"b","isManaged":true}]}`,
				`{"totalCount":4,"results":[{"id":"2","udid":"b","isManaged":true},{"id":"4","udid":"d","isManaged":true}]}`,
			},
			wantErr: "read 3 distinct computers of 4",
		},
		{
			name: "duplicate_without_id",
			pages: []string{
				`{"totalCount":4,"results":[{"udid":"a","isManaged":true},{"udid":"b","isManaged":true}]}`,
				`{"totalCount":4,"results":[{"udid":"b","isManaged":true},{"udid":"d","isManaged":true}]}`,
			},
			wantErr: "read 3 distinct computers of 4",
		},
		{
			name: "count_changed",
			pages: []string{
				`{"totalCount":4,"results":[{"id":"1","udid":"a","isManaged":true},{"id":"2","udid":"b","isManaged":true}]}`,
				`{"totalCount":3,"results":[{"id":"4","udid":"d","isManaged":true}]}`,
			},
			wantErr: "computer count changed from 4 to 3",
		},
		{
			name: "shared_udid",
			pages: []string{
				`{"totalCount":5,"results":[{"id":"1","udid":"a","isManaged":true},{"id":"2","udid":"b","isManaged":true}]}`,
				`{"totalCount":5,"results":[{"id":"3","udid":"c","isManaged":true},{"id":"4","udid":"d","isManaged":true}]}`,
				`{"totalCount":5,"results":[{"id":"5","udid":"d","isManaged":true}]}`,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			managed := boolPtr(true)
			fs := &fakeServer{pageSize: 2}
			for _, id := range []string{"a", "b", "c", "d"} {
				fs.computers = append(fs.computers, jamf.Computer{UDID: strPtr(id), Name: strPtr("host-" + id), IsManaged: managed})
			}
			p, _, _ := newTestProvider(t, fs)
			store := newMemStore()
			collectDocs(t.Context(), t, p, store, true)

			fs.rawPages = test.pages
			var deleted []string
			pub := func(_ context.Context, doc entcollect.Document) error {
				if doc.Action == entcollect.ActionDeleted {
					deleted = append(deleted, doc.ID)
				}
				return nil
			}
			err := p.FullSync(t.Context(), store, pub, slog.New(slog.NewTextHandler(newTestLogWriter(t), nil)))
			switch {
			case test.wantErr == "" && err != nil:
				t.Errorf("FullSync error = %v; want nil", err)
			case test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)):
				t.Errorf("FullSync error = %v; want one containing %q", err, test.wantErr)
			}
			if len(deleted) != 0 {
				t.Errorf("deleted %v; want none", deleted)
			}
		})
	}
}

// TestFullSync_EarlyEmptyPage checks that a page with no computers before
// totalCount computers have been read fails the sync, and that the
// computers not read are not reported deleted.
func TestFullSync_EarlyEmptyPage(t *testing.T) {
	managed := boolPtr(true)
	fs := &fakeServer{pageSize: 2}
	for _, id := range []string{"a", "b", "c", "d"} {
		fs.computers = append(fs.computers, jamf.Computer{UDID: strPtr(id), Name: strPtr("host-" + id), IsManaged: managed})
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()
	collectDocs(t.Context(), t, p, store, true)

	// The second page comes back empty, although totalCount is 4.
	fs.served = 2
	var deleted []string
	pub := func(_ context.Context, doc entcollect.Document) error {
		if doc.Action == entcollect.ActionDeleted {
			deleted = append(deleted, doc.ID)
		}
		return nil
	}
	err := p.FullSync(t.Context(), store, pub, slog.New(slog.NewTextHandler(newTestLogWriter(t), nil)))
	if err == nil || !strings.Contains(err.Error(), "no computers after 2 of 4") {
		t.Errorf("FullSync error = %v; want one about the empty page", err)
	}
	if len(deleted) != 0 {
		t.Errorf("deleted %v; want none", deleted)
	}
}

// TestFullSync_RetryTransient checks that a token or computers request
// that fails for a reason that may be transient is retried, and that the
// retry is logged with the request's URL.
func TestFullSync_RetryTransient(t *testing.T) {
	jamf.SetFastRetry(t)
	const (
		tokenPath     = "/api/v1/auth/token"
		computersPath = "/api/preview/computers"
	)
	for _, test := range []struct {
		name          string
		fs            *fakeServer
		wantTokens    int64
		wantComputers int64
		wantLogged    string // The path of the retried request.
	}{
		{name: "server_error", fs: &fakeServer{fail: []int{http.StatusServiceUnavailable}}, wantTokens: 1, wantComputers: 2, wantLogged: computersPath},
		{name: "too_many_requests", fs: &fakeServer{fail: []int{http.StatusTooManyRequests}}, wantTokens: 1, wantComputers: 2, wantLogged: computersPath},
		{name: "client_timeout", fs: &fakeServer{slow: 1}, wantTokens: 1, wantComputers: 2, wantLogged: computersPath},
		{name: "token_server_error", fs: &fakeServer{tokenFail: []int{http.StatusServiceUnavailable}}, wantTokens: 2, wantComputers: 1, wantLogged: tokenPath},
		{name: "token_too_many_requests", fs: &fakeServer{tokenFail: []int{http.StatusTooManyRequests}}, wantTokens: 2, wantComputers: 1, wantLogged: tokenPath},
		{name: "token_client_timeout", fs: &fakeServer{tokenSlow: 1}, wantTokens: 2, wantComputers: 1, wantLogged: tokenPath},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.fs.computers = []jamf.Computer{{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: boolPtr(true)}}
			srv := httptest.NewTLSServer(test.fs.handler(t))
			t.Cleanup(srv.Close)
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatalf("parse server URL: %v", err)
			}
			cfg := jamf.DefaultConfig()
			cfg.TenantID = u.Host
			cfg.Username = "user"
			cfg.Password = "pass"
			client := srv.Client()
			// Long enough for a request that is answered, including a
			// new TLS handshake, on a slow machine.
			client.Timeout = time.Second
			p := jamf.NewWithClient(cfg, client)

			var docs int
			pub := func(context.Context, entcollect.Document) error {
				docs++
				return nil
			}
			var logs strings.Builder
			log := slog.New(slog.NewTextHandler(io.MultiWriter(&logs, newTestLogWriter(t)), nil))
			err = p.FullSync(t.Context(), newMemStore(), pub, log)
			if err != nil {
				t.Fatalf("sync: %v", err)
			}
			if docs != 1 {
				t.Errorf("got %d docs; want 1", docs)
			}
			if got := test.fs.tokensSeen.Load(); got != test.wantTokens {
				t.Errorf("got %d token requests; want %d", got, test.wantTokens)
			}
			if got := test.fs.computersSeen.Load(); got != test.wantComputers {
				t.Errorf("got %d computers requests; want %d", got, test.wantComputers)
			}
			if !strings.Contains(logs.String(), u.Host+test.wantLogged) {
				t.Errorf("retry log does not name %s%s:\n%s", u.Host, test.wantLogged, logs.String())
			}
		})
	}
}

// TestFullSync_TokenExpiresDuringRetry checks that a computers request
// that is retried after its token has expired is sent with a new token.
func TestFullSync_TokenExpiresDuringRetry(t *testing.T) {
	jamf.SetFastRetry(t)
	// The first computers request is not answered until the client
	// times out after two seconds, by which time the first token has
	// expired. Each margin of a second leaves time for a new TLS
	// handshake on a slow machine.
	fs := &fakeServer{
		computers: []jamf.Computer{{UDID: strPtr("aaa"), Name: strPtr("host-a"), IsManaged: boolPtr(true)}},
		slow:      1,
		tokenTTL:  time.Second,
	}
	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	cfg := jamf.DefaultConfig()
	cfg.TenantID = u.Host
	cfg.Username = "user"
	cfg.Password = "pass"
	cfg.TokenGrace = 0
	client := srv.Client()
	client.Timeout = 2 * time.Second
	p := jamf.NewWithClient(cfg, client)

	docs := collectDocs(t.Context(), t, p, newMemStore(), true)
	if len(docs) != 1 {
		t.Errorf("got %d docs; want 1", len(docs))
	}
	if got := fs.tokensSeen.Load(); got != 2 {
		t.Errorf("got %d token requests; want 2", got)
	}
	if got := fs.computersSeen.Load(); got != 2 {
		t.Errorf("got %d computers requests; want 2", got)
	}
}

// TestFullSync_ErrorResponse checks that the error for a non-200
// response names the status and holds the Jamf API error in the body, or
// else the body.
func TestFullSync_ErrorResponse(t *testing.T) {
	for _, test := range []struct {
		name         string
		fs           *fakeServer
		want         string
		wantAPIError bool
	}{
		{
			name: "jamf_error",
			fs: &fakeServer{
				tokenFail: []int{http.StatusUnauthorized},
				failBody:  `{"httpStatus":401,"errors":[{"code":"INVALID_CREDENTIALS","description":"Invalid username or password"}]}`,
			},
			want:         "jamf: get token: 401 Unauthorized: jamf api error: http 401: INVALID_CREDENTIALS: Invalid username or password",
			wantAPIError: true,
		},
		{
			name: "other_body",
			fs:   &fakeServer{fail: []int{http.StatusForbidden}},
			want: "jamf: get computers page 0: 403 Forbidden: Forbidden",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, _, _ := newTestProvider(t, test.fs)
			pub := func(context.Context, entcollect.Document) error { return nil }
			log := slog.New(slog.NewTextHandler(newTestLogWriter(t), nil))
			err := p.FullSync(t.Context(), newMemStore(), pub, log)
			if err == nil {
				t.Fatal("expected an error")
			}
			if err.Error() != test.want {
				t.Errorf("got error %q; want %q", err, test.want)
			}
			var apiErr *jamf.APIError
			if got := errors.As(err, &apiErr); got != test.wantAPIError {
				t.Errorf("errors.As(err, *APIError) = %t; want %t", got, test.wantAPIError)
			}
		})
	}
}

func TestFullSync_Pagination(t *testing.T) {
	managed := boolPtr(true)
	computers := make([]jamf.Computer, 5)
	for i := range computers {
		udid := fmt.Sprintf("dev-%02d", i)
		computers[i] = jamf.Computer{UDID: strPtr(udid), IsManaged: managed}
	}

	fs := &fakeServer{computers: computers, pageSize: 2}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)
	if len(docs) != 5 {
		t.Fatalf("got %d docs; want 5", len(docs))
	}

	var ids []string
	for _, d := range docs {
		ids = append(ids, d.ID)
	}
	slices.Sort(ids)
	for i, want := range []string{"dev-00", "dev-01", "dev-02", "dev-03", "dev-04"} {
		if ids[i] != want {
			t.Errorf("ids[%d] = %q; want %q", i, ids[i], want)
		}
	}
}

func TestIncrementalSync_CursorKey(t *testing.T) {
	managed := boolPtr(true)
	fs := &fakeServer{
		computers: []jamf.Computer{
			{UDID: strPtr("aaa"), IsManaged: managed},
		},
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()

	collectDocs(t.Context(), t, p, store, false)

	var cursor time.Time
	if err := store.Get("jamf.cursor.last_update", &cursor); err != nil {
		t.Errorf("get last_update cursor: %v", err)
	}
	if cursor.IsZero() {
		t.Errorf("last_update cursor is zero")
	}

	// FullSync cursor must NOT be set.
	var syncCursor time.Time
	if err := store.Get("jamf.cursor.last_sync", &syncCursor); err == nil {
		t.Errorf("last_sync cursor unexpectedly set by IncrementalSync")
	}
}

func TestFullSync_MissingUDID(t *testing.T) {
	managed := boolPtr(true)
	fs := &fakeServer{
		computers: []jamf.Computer{
			{UDID: nil, Name: strPtr("no-udid"), IsManaged: managed},
			{UDID: strPtr("bbb"), Name: strPtr("host-b"), IsManaged: managed},
		},
	}
	p, _, _ := newTestProvider(t, fs)
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)

	// Only the device with a valid UDID is published.
	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1 (nil-UDID device must be skipped)", len(docs))
	}
	if docs[0].ID != "bbb" {
		t.Errorf("doc ID = %q; want %q", docs[0].ID, "bbb")
	}
}

func BenchmarkJamfFullSync(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("entities=%d", n), func(b *testing.B) {
			fs := &fakeServer{computers: generateComputers(n)}
			p := newBenchProvider(b, fs)

			log := slog.New(slog.NewTextHandler(&noopWriter{}, nil))
			ctx := context.Background()

			b.ReportAllocs()
			fs.resetRequests()
			b.ResetTimer()
			var lastDocs []entcollect.Document
			for range b.N {
				store := newMemStore()
				lastDocs = lastDocs[:0]
				pub := func(_ context.Context, doc entcollect.Document) error {
					lastDocs = append(lastDocs, doc)
					return nil
				}
				err := p.FullSync(ctx, store, pub, log)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(fs.requestCount())/float64(b.N), "api-calls/op")
			if len(lastDocs) > 0 {
				total := docFieldsBytes(lastDocs)
				b.ReportMetric(float64(total)/float64(len(lastDocs)), "bytes/doc")
			}
		})
	}
}

func BenchmarkJamfIncrementalSync(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("entities=%d", n), func(b *testing.B) {
			fs := &fakeServer{computers: generateComputers(n)}
			p := newBenchProvider(b, fs)

			log := slog.New(slog.NewTextHandler(&noopWriter{}, nil))
			ctx := context.Background()

			b.ReportAllocs()
			fs.resetRequests()
			b.ResetTimer()
			var lastDocs []entcollect.Document
			for range b.N {
				store := newMemStore()
				lastDocs = lastDocs[:0]
				pub := func(_ context.Context, doc entcollect.Document) error {
					lastDocs = append(lastDocs, doc)
					return nil
				}
				err := p.IncrementalSync(ctx, store, pub, log)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(fs.requestCount())/float64(b.N), "api-calls/op")
			if len(lastDocs) > 0 {
				total := docFieldsBytes(lastDocs)
				b.ReportMetric(float64(total)/float64(len(lastDocs)), "bytes/doc")
			}
		})
	}
}

func collectDocs(ctx context.Context, t *testing.T, p *jamf.Provider, store entcollect.Store, full bool) []entcollect.Document {
	t.Helper()
	var docs []entcollect.Document
	pub := func(_ context.Context, doc entcollect.Document) error {
		docs = append(docs, doc)
		return nil
	}
	log := slog.New(slog.NewTextHandler(newTestLogWriter(t), nil))

	var err error
	if full {
		err = p.FullSync(ctx, store, pub, log)
	} else {
		err = p.IncrementalSync(ctx, store, pub, log)
	}
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return docs
}

func newTestProvider(t *testing.T, fs *fakeServer) (*jamf.Provider, *httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := jamf.DefaultConfig()
	cfg.TenantID = u.Host
	cfg.Username = "user"
	cfg.Password = "pass"
	cfg.PageSize = fs.pageSize

	p := jamf.NewWithClient(cfg, srv.Client())
	return p, srv, u.Host
}

func generateComputers(n int) []jamf.Computer {
	managed := boolPtr(true)
	cs := make([]jamf.Computer, n)
	for i := range n {
		udid := fmt.Sprintf("dev-%06d", i)
		name := fmt.Sprintf("host-%d", i)
		cs[i] = jamf.Computer{UDID: strPtr(udid), Name: strPtr(name), IsManaged: managed}
	}
	return cs
}

func newBenchProvider(b *testing.B, fs *fakeServer) *jamf.Provider {
	b.Helper()
	srv := httptest.NewTLSServer(fs.handler(b))
	b.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		b.Fatalf("parse server URL: %v", err)
	}

	cfg := jamf.DefaultConfig()
	cfg.TenantID = u.Host
	cfg.Username = "user"
	cfg.Password = "pass"
	cfg.PageSize = fs.pageSize
	return jamf.NewWithClient(cfg, srv.Client())
}

// fakeServer holds the current list of computers served by the test server and
// the page size it simulates.
type fakeServer struct {
	computers []jamf.Computer
	pageSize  int
	requests  atomic.Int64

	// rawToken, if set, is the body of every token response.
	rawToken string
	// rawComputers, if set, is the body of every computers response.
	rawComputers string
	// rawPages, if set, holds the body of the computers response for each
	// page.
	rawPages []string
	// served, if positive, limits the computers returned to the first
	// served, while totalCount still counts them all.
	served int
	// fail holds the status codes of the first computers requests, and
	// slow how many of the first computers requests are never answered:
	// they wait until the client gives up. tokenFail and tokenSlow do the
	// same for token requests. failBody, if set, is the body of each
	// failed response.
	fail          []int
	slow          int
	computersSeen atomic.Int64
	tokenFail     []int
	tokenSlow     int
	tokensSeen    atomic.Int64
	failBody      string

	// tokenTTL, if set, is how long each token lasts. Tokens are then
	// numbered, and a request with an expired token gets a 401 response,
	// as from Jamf. Otherwise every token is test-token and lasts 30
	// minutes.
	tokenTTL time.Duration
	expiry   sync.Map // Token to its expiry time, when tokenTTL is set.
}

func (fs *fakeServer) resetRequests()      { fs.requests.Store(0) }
func (fs *fakeServer) requestCount() int64 { return fs.requests.Load() }

func (fs *fakeServer) handler(tb testing.TB) http.Handler {
	tb.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/v1/auth/token", func(w http.ResponseWriter, r *http.Request) {
		fs.requests.Add(1)
		n := int(fs.tokensSeen.Add(1))
		if n <= fs.tokenSlow {
			<-r.Context().Done()
			return
		}
		if n <= len(fs.tokenFail) {
			fs.writeFailure(w, fs.tokenFail[n-1])
			return
		}
		if fs.rawToken != "" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fs.rawToken)
			return
		}
		tok := struct {
			Token   string    `json:"token"`
			Expires time.Time `json:"expires"`
		}{
			Token:   "test-token",
			Expires: time.Now().Add(30 * time.Minute),
		}
		if fs.tokenTTL > 0 {
			tok.Token = fmt.Sprintf("test-token-%d", n)
			tok.Expires = time.Now().Add(fs.tokenTTL)
			fs.expiry.Store(tok.Token, tok.Expires)
		}
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(tok)
		if err != nil {
			tb.Errorf("encode token response: %v", err)
		}
	})

	mux.HandleFunc("GET /api/preview/computers", func(w http.ResponseWriter, r *http.Request) {
		fs.requests.Add(1)
		// Check that the client sent a token it was given.
		if !fs.authorized(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := int(fs.computersSeen.Add(1))
		if n <= fs.slow {
			<-r.Context().Done()
			return
		}
		if n <= len(fs.fail) {
			fs.writeFailure(w, fs.fail[n-1])
			return
		}
		if fs.rawComputers != "" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fs.rawComputers)
			return
		}
		if fs.rawPages != nil {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page >= len(fs.rawPages) {
				tb.Errorf("request for page %d of %d", page, len(fs.rawPages))
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fs.rawPages[page])
			return
		}
		all := fs.computers
		total := len(all)
		if fs.served > 0 {
			all = all[:fs.served:fs.served]
		}

		page := 0
		pageSize := len(all)
		if v := r.URL.Query().Get("page"); v != "" {
			page, _ = strconv.Atoi(v)
		}
		if v := r.URL.Query().Get("page-size"); v != "" {
			pageSize, _ = strconv.Atoi(v)
		}

		start := min(page*pageSize, len(all))
		end := min(start+pageSize, len(all))

		resp := struct {
			TotalCount int             `json:"totalCount"`
			Results    []jamf.Computer `json:"results"`
		}{
			TotalCount: total,
			Results:    all[start:end],
		}
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(resp)
		if err != nil {
			tb.Errorf("encode computers response: %v", err)
		}
	})

	return mux
}

// authorized reports whether r holds a token that the server gave and
// that has not expired.
func (fs *fakeServer) authorized(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	if fs.tokenTTL <= 0 {
		return tok == "test-token"
	}
	exp, ok := fs.expiry.Load(tok)
	return ok && time.Now().Before(exp.(time.Time))
}

// writeFailure writes a response with the given status code, and with
// failBody as its body if it is set.
func (fs *fakeServer) writeFailure(w http.ResponseWriter, code int) {
	if fs.failBody == "" {
		http.Error(w, http.StatusText(code), code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, fs.failBody)
}

// memStore is a minimal in-memory Store for testing.
type memStore struct {
	data map[string]json.RawMessage
}

func newMemStore() *memStore {
	return &memStore{data: make(map[string]json.RawMessage)}
}

func (m *memStore) Get(key string, dst any) error {
	raw, ok := m.data[key]
	if !ok {
		return fmt.Errorf("memstore get %q: %w", key, entcollect.ErrKeyNotFound)
	}
	return json.Unmarshal(raw, dst)
}

func (m *memStore) Set(key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	m.data[key] = raw
	return nil
}

func (m *memStore) Delete(key string) error {
	delete(m.data, key)
	return nil
}

func (m *memStore) Each(fn func(string, func(any) error) (bool, error)) error {
	for k, v := range m.data {
		v := v
		cont, err := fn(k, func(dst any) error { return json.Unmarshal(v, dst) })
		if err != nil {
			return err
		}
		if !cont {
			return nil
		}
	}
	return nil
}

// testLogWriter bridges slog to t.Log.
type testLogWriter struct{ t *testing.T }

func newTestLogWriter(t *testing.T) *testLogWriter { return &testLogWriter{t: t} }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

type noopWriter struct{}

func (noopWriter) Write(p []byte) (int, error) { return len(p), nil }

func boolPtr(b bool) *bool    { return &b }
func strPtr(s string) *string { return &s }

func docFieldsBytes(docs []entcollect.Document) int {
	total := 0
	for _, d := range docs {
		b, _ := json.Marshal(d.Fields)
		total += len(b)
	}
	return total
}

func TestConfigValidate(t *testing.T) {
	valid := func() jamf.Config {
		cfg := jamf.DefaultConfig()
		cfg.TenantID = "example.jamfcloud.com"
		cfg.Username = "user"
		cfg.Password = "pass"
		return cfg
	}
	tests := []struct {
		name    string
		modify  func(*jamf.Config)
		wantErr string
	}{
		{name: "defaults", modify: func(*jamf.Config) {}},
		{name: "tenant_with_port", modify: func(c *jamf.Config) { c.TenantID = "127.0.0.1:8443" }},
		{name: "zero_page_size", modify: func(c *jamf.Config) { c.PageSize = 0 }},
		{name: "zero_token_grace", modify: func(c *jamf.Config) { c.TokenGrace = 0 }},
		{name: "one_shard", modify: func(c *jamf.Config) { c.IDSetShards = 1 }},
		{name: "tenant_ipv6", modify: func(c *jamf.Config) { c.TenantID = "[2001:db8::1]" }},
		{name: "tenant_ipv6_with_port", modify: func(c *jamf.Config) { c.TenantID = "[::1]:8443" }},
		{name: "tenant_max_port", modify: func(c *jamf.Config) { c.TenantID = "example.jamfcloud.com:65535" }},
		{name: "tenant_empty_port", modify: func(c *jamf.Config) { c.TenantID = "example.jamfcloud.com:" }, wantErr: "jamf_tenant must be only a host"},
		{name: "tenant_zero_port", modify: func(c *jamf.Config) { c.TenantID = "example.jamfcloud.com:0" }, wantErr: "jamf_tenant must be only a host"},
		{name: "tenant_port_out_of_range", modify: func(c *jamf.Config) { c.TenantID = "example.jamfcloud.com:65536" }, wantErr: "jamf_tenant must be only a host"},
		{name: "tenant_ipv6_unbracketed", modify: func(c *jamf.Config) { c.TenantID = "2001:db8::1" }, wantErr: "jamf_tenant must be only a host"},
		{name: "missing_tenant", modify: func(c *jamf.Config) { c.TenantID = "" }, wantErr: "jamf_tenant is required"},
		{name: "tenant_with_scheme", modify: func(c *jamf.Config) { c.TenantID = "https://example.jamfcloud.com" }, wantErr: "jamf_tenant must be only a host"},
		{name: "tenant_with_path", modify: func(c *jamf.Config) { c.TenantID = "example.jamfcloud.com/api" }, wantErr: "jamf_tenant must be only a host"},
		{name: "tenant_with_user", modify: func(c *jamf.Config) { c.TenantID = "user@example.jamfcloud.com" }, wantErr: "jamf_tenant must be only a host"},
		{name: "tenant_with_query", modify: func(c *jamf.Config) { c.TenantID = "example.jamfcloud.com?a=b" }, wantErr: "jamf_tenant must be only a host"},
		{name: "tenant_port_only", modify: func(c *jamf.Config) { c.TenantID = ":8443" }, wantErr: "jamf_tenant must be only a host"},
		{name: "tenant_with_space", modify: func(c *jamf.Config) { c.TenantID = "example jamfcloud.com" }, wantErr: "jamf_tenant must be only a host"},
		{name: "negative_page_size", modify: func(c *jamf.Config) { c.PageSize = -1 }, wantErr: "page_size must not be negative"},
		{name: "zero_shards", modify: func(c *jamf.Config) { c.IDSetShards = 0 }, wantErr: "idset_shards must be at least 1"},
		{name: "negative_token_grace", modify: func(c *jamf.Config) { c.TokenGrace = -time.Second }, wantErr: "token_grace_period must not be negative"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := valid()
			test.modify(&cfg)
			err := cfg.Validate()
			switch {
			case test.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v; want nil", err)
			case test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)):
				t.Errorf("Validate() = %v; want error containing %q", err, test.wantErr)
			}
		})
	}
}
