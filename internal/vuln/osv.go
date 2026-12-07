package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// DefaultBaseURL is the OSV API endpoint.
const DefaultBaseURL = "https://api.osv.dev"

const (
	// maxBatch is the largest querybatch request OSV accepts.
	maxBatch = 1000
	// maxResponse bounds the size of a response (OSV caps HTTP/1.1
	// responses at 32 MiB).
	maxResponse = 32 << 20
	maxPages    = 10
	maxAttempts = 3
)

// retryDelay is the wait before the first retry; it grows linearly.
var retryDelay = time.Second

// osvQuery is a querybatch query.
type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// osvRef is a vulnerability reference returned by querybatch.
type osvRef struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

// osvVuln is the subset of an OSV record used by Jarsight
// (https://ossf.github.io/osv-schema/).
type osvVuln struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn,omitempty"`
	Aliases   []string `json:"aliases,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Details   string   `json:"details,omitempty"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity,omitempty"`
	Affected   []osvAffected `json:"affected,omitempty"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references,omitempty"`
	DatabaseSpecific struct {
		Severity string   `json:"severity,omitempty"`
		CWEIDs   []string `json:"cwe_ids,omitempty"`
	} `json:"database_specific"`
}

// osvAffected lists the versions of a package that a record affects.
type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string     `json:"type"`
		Events []osvEvent `json:"events"`
	} `json:"ranges,omitempty"`
	// Versions lists affected versions explicitly.
	Versions []string `json:"versions,omitempty"`
}

// osvEvent is an event of an affected range: exactly one field is set.
type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// client talks to the OSV API.
type client struct {
	base      string
	http      *http.Client
	userAgent string
}

func (c *client) do(ctx context.Context, method, path string, body any, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	var lastErr error
	for attempt := range maxAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * retryDelay):
			}
		}
		retry, err := c.once(ctx, method, path, payload, out)
		if err == nil || !retry {
			return err
		}
		lastErr = err
	}
	return lastErr
}

// once performs a single request; retry reports whether a failure is
// worth retrying (network errors, 429 and 5xx).
func (c *client) once(ctx context.Context, method, path string, payload []byte, out any) (retry bool, err error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return ctx.Err() == nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return retry, fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return true, err
	}
	if len(data) > maxResponse {
		return false, fmt.Errorf("%s %s: response larger than %d bytes", method, path, maxResponse)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return false, fmt.Errorf("%s %s: invalid JSON: %w", method, path, err)
	}
	return false, nil
}

// queryBatch returns, for each query, the vulnerabilities affecting it,
// following pagination.
func (c *client) queryBatch(ctx context.Context, queries []osvQuery) ([][]osvRef, error) {
	results := make([][]osvRef, len(queries))
	for start := 0; start < len(queries); start += maxBatch {
		end := min(start+maxBatch, len(queries))
		pending := map[int]osvQuery{}
		for i := start; i < end; i++ {
			pending[i] = queries[i]
		}
		for page := 0; len(pending) > 0; page++ {
			if page == maxPages {
				return nil, errors.New("querybatch: too many result pages")
			}
			idx := make([]int, 0, len(pending))
			batch := make([]osvQuery, 0, len(pending))
			for i := start; i < end; i++ {
				if q, ok := pending[i]; ok {
					idx = append(idx, i)
					batch = append(batch, q)
				}
			}
			var resp struct {
				Results []struct {
					Vulns         []osvRef `json:"vulns"`
					NextPageToken string   `json:"next_page_token"`
				} `json:"results"`
			}
			if err := c.do(ctx, http.MethodPost, "/v1/querybatch", map[string]any{"queries": batch}, &resp); err != nil {
				return nil, err
			}
			if len(resp.Results) != len(batch) {
				return nil, fmt.Errorf("querybatch: %d results for %d queries", len(resp.Results), len(batch))
			}
			pending = map[int]osvQuery{}
			for j, r := range resp.Results {
				i := idx[j]
				results[i] = append(results[i], r.Vulns...)
				if r.NextPageToken != "" {
					q := queries[i]
					q.PageToken = r.NextPageToken
					pending[i] = q
				}
			}
		}
	}
	return results, nil
}

// get fetches a full vulnerability record.
func (c *client) get(ctx context.Context, id string) (*osvVuln, error) {
	var v osvVuln
	if err := c.do(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, &v); err != nil {
		return nil, err
	}
	if v.ID != id {
		return nil, fmt.Errorf("vulns/%s: response is for %q", id, v.ID)
	}
	return &v, nil
}
