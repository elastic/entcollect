// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package jamf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/elastic/entcollect/internal/httpretry"
)

// Token is a Jamf API bearer token.
type Token struct {
	Token   string    `json:"token"`
	Expires time.Time `json:"expires"`
}

// valid reports whether the token will remain valid for at least grace longer.
func (t Token) valid(grace time.Duration) bool {
	return t.Token != "" && !t.Expires.IsZero() && time.Until(t.Expires) > grace
}

// getToken obtains a bearer token for the Jamf tenant using basic auth.
// Retried requests are logged to log.
func getToken(ctx context.Context, client *http.Client, tenant, username, password string, log *slog.Logger) (Token, error) {
	u := &url.URL{Scheme: "https", Host: tenant, Path: "/api/v1/auth/token"}

	var tok Token
	err := doWithRetry(ctx, client, log.With("url", u.String()),
		func(ctx context.Context) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Accept", "application/json")
			req.SetBasicAuth(username, password)
			return req, nil
		},
		func(body []byte) error {
			var probe struct {
				Errors any `json:"errors"`
			}
			if err := json.Unmarshal(body, &probe); err != nil {
				return err
			}
			if probe.Errors != nil {
				if err := parseAPIError(body); err != nil {
					return err
				}
			}
			return json.Unmarshal(body, &tok)
		},
	)
	return tok, err
}

// Computers is the response from the Jamf computers list endpoint.
type Computers struct {
	TotalCount int        `json:"totalCount"`
	Results    []Computer `json:"results"`
	Errors     any        `json:"errors,omitempty"`

	// recordIDs holds the Jamf record id of each result, or "" if it
	// has none. It is kept out of Computer so that documents do not
	// gain a field.
	recordIDs []string
}

// Computer holds the details of a Jamf-managed device.
//
// See https://developer.jamf.com/jamf-pro/reference/get_preview-computers for details.
type Computer struct {
	Location                                Location  `json:"location,omitempty"`
	Site                                    *string   `json:"site"`
	Name                                    *string   `json:"name"`
	UDID                                    *string   `json:"udid"`
	SerialNumber                            *string   `json:"serialNumber"`
	OperatingSystemVersion                  *string   `json:"operatingSystemVersion"`
	OperatingSystemBuild                    *string   `json:"operatingSystemBuild"`
	OperatingSystemSupplementalBuildVersion *string   `json:"operatingSystemSupplementalBuildVersion"`
	OperatingSystemRapidSecurityResponse    *string   `json:"operatingSystemRapidSecurityResponse"`
	MACAddress                              *string   `json:"macAddress"`
	AssetTag                                *string   `json:"assetTag"`
	ModelIdentifier                         *string   `json:"modelIdentifier"`
	MDMAccessRights                         *int      `json:"mdmAccessRights"`
	LastContactDate                         time.Time `json:"lastContactDate"`
	LastReportDate                          time.Time `json:"lastReportDate"`
	LastEnrolledDate                        time.Time `json:"lastEnrolledDate"`
	IPAddress                               *string   `json:"ipAddress"`
	ManagementID                            *string   `json:"managementId"`
	IsManaged                               *bool     `json:"isManaged"`
}

// Location is the location details for a Jamf device.
type Location struct {
	Username     *string `json:"username,omitempty"`
	RealName     *string `json:"realName,omitempty"`
	EmailAddress *string `json:"emailAddress,omitempty"`
	Position     *string `json:"position,omitempty"`
	PhoneNumber  *string `json:"phoneNumber,omitempty"`
	Department   *string `json:"department,omitempty"`
	Building     *string `json:"building,omitempty"`
	Room         *string `json:"room,omitempty"`
}

// getComputers returns one page of computers from the Jamf Pro preview API.
// page is zero-indexed. If pageSize is zero, the page-size parameter is
// omitted and the server's default page size is used. The token for each
// attempt is obtained from token. Retried requests are logged to log.
func getComputers(ctx context.Context, client *http.Client, tenant string, token func(context.Context) (Token, error), page, pageSize int, log *slog.Logger) (Computers, error) {
	q := url.Values{"page": {strconv.Itoa(page)}}
	if pageSize > 0 {
		q.Set("page-size", strconv.Itoa(pageSize))
	}
	u := &url.URL{Scheme: "https", Host: tenant, Path: "/api/preview/computers", RawQuery: q.Encode()}

	var computers Computers
	err := doWithRetry(ctx, client, log.With("url", u.String()),
		func(ctx context.Context) (*http.Request, error) {
			tok, err := token(ctx)
			if err != nil {
				return nil, err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok.Token)
			return req, nil
		},
		func(body []byte) error {
			if err := json.Unmarshal(body, &computers); err != nil {
				return err
			}
			if computers.Errors != nil {
				if err := parseAPIError(body); err != nil {
					return err
				}
			}
			// Computers.TotalCount can't tell a missing totalCount
			// from 0, so decode it again to check that it is there.
			// Without it, paging would stop after this page and
			// later devices would be reported deleted. The record
			// ids are collected at the same time.
			var probe struct {
				TotalCount *int `json:"totalCount"`
				Results    []struct {
					ID string `json:"id"`
				} `json:"results"`
			}
			if err := json.Unmarshal(body, &probe); err != nil {
				return err
			}
			if probe.TotalCount == nil {
				return errors.New("computers response has no totalCount")
			}
			computers.recordIDs = make([]string, len(probe.Results))
			for i, r := range probe.Results {
				computers.recordIDs[i] = r.ID
			}
			return nil
		},
	)
	return computers, err
}

// doWithRetry executes an HTTP request, retrying transient failures with
// exponential backoff (see httpretry): transport errors including client
// timeouts, 429 responses, 5xx responses other than 501, and empty or
// unreadable bodies. buildReq is called fresh on each attempt. onBody is
// called with the response body when the server returns HTTP 200; any
// error it returns is not retried.
func doWithRetry(ctx context.Context, client *http.Client, log *slog.Logger, buildReq func(context.Context) (*http.Request, error), onBody func([]byte) error) error {
	resp, err := httpretry.Do(ctx, retryPolicy, log, func(ctx context.Context) (*http.Response, error) {
		req, err := buildReq(ctx)
		if err != nil {
			return nil, httpretry.Permanent(err)
		}
		return client.Do(req)
	})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return responseError(resp.Status, resp.Body)
	}
	return onBody(resp.Body)
}

// responseError returns the error for a response with the given status
// and body. It holds the Jamf API error the body describes, if there is
// one, or else the start of the body.
func responseError(status string, body []byte) error {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return fmt.Errorf("%s: empty response body", status)
	}
	var e APIError
	if err := json.Unmarshal(body, &e); err == nil && len(e.Errors) != 0 {
		return fmt.Errorf("%s: %w", status, &e)
	}
	const limit = 256
	if len(body) > limit {
		body = append(body[:limit:limit], "..."...)
	}
	return fmt.Errorf("%s: %s", status, body)
}

// retryPolicy is the retry policy for Jamf API requests. It is a variable
// so tests can shorten it.
var retryPolicy = httpretry.Policy{
	Attempts:  5,
	BaseDelay: time.Second,
	MaxDelay:  30 * time.Second,
}

// APIError is an error returned by the Jamf API.
type APIError struct {
	Status int `json:"httpStatus"`
	Errors []struct {
		Code        string `json:"code"`
		Description string `json:"description"`
	} `json:"errors"`
}

func (e *APIError) Error() string {
	msg := "jamf api error"
	if e.Status != 0 {
		msg += fmt.Sprintf(": http %d", e.Status)
	}
	if len(e.Errors) == 0 {
		return msg
	}
	msgs := make([]string, len(e.Errors))
	for i, d := range e.Errors {
		msgs[i] = d.Code + ": " + d.Description
	}
	return msg + ": " + strings.Join(msgs, "; ")
}

// parseAPIError returns the API error described by body, or nil if body
// describes none.
func parseAPIError(body []byte) error {
	var e APIError
	if err := json.Unmarshal(body, &e); err != nil {
		return fmt.Errorf("could not parse API error: %w", err)
	}
	if e.Status == 0 && len(e.Errors) == 0 {
		return nil
	}
	return &e
}
