package names

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	apiBase = "https://api.cloudflare.com/client/v4"

	callTimeout = 10 * time.Second
	maxCalls    = 200       // of one run
	maxBody     = 4 << 20   // of one answer
	maxItem     = 256 << 10 // of one item of a list
	maxField    = 2048      // of one field that is kept
	maxHost     = 255
	maxText     = 200 // bytes of a text for people
)

// client reads the Cloudflare API for one run and is dropped with the token at
// the end of it. get is its only way out: one host, GET, no redirects, and no
// proxy, because a proxy from the environment would be a second host.
type client struct {
	http  *http.Client
	base  string
	token string
	// ready is asked before each call, so that a run ends when the token is taken
	// away.
	ready func() bool
	calls int
}

func newClient(base, token string, ready func() bool) *client {
	return &client{base: base, token: token, ready: ready, http: &http.Client{
		Timeout: callTimeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: callTimeout}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 1,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *client) close() { c.http.CloseIdleConnections() }

// callError is a call without a usable answer.
type callError struct {
	status  int // HTTP status, 0 without an answer
	code    int // Cloudflare's number, or the HTTP status
	message string
	retry   time.Duration // Retry-After
}

func (e *callError) Error() string { return e.message }

// denied: the token may not read this. Another part can still work.
func (e *callError) denied() bool {
	return e.status == http.StatusUnauthorized || e.status == http.StatusForbidden
}

// ends reports that the next call would fare no better: Cloudflare is busy,
// broken or not to be reached, or the run is out of time.
func (e *callError) ends() bool {
	return e.status == 0 || e.status == http.StatusTooManyRequests || e.status >= 500
}

type resultInfo struct {
	TotalCount int `json:"total_count"`
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  json.RawMessage `json:"errors"`
	Result  json.RawMessage `json:"result"`
	Info    resultInfo      `json:"result_info"`
}

// get reads one answer into out. Its errors never hold the address that was asked
// for or anything that was sent.
func (c *client) get(ctx context.Context, path string, query url.Values, out any) (resultInfo, *callError) {
	if !c.ready() {
		return resultInfo{}, &callError{message: "the token was taken away"}
	}
	if c.calls++; c.calls > maxCalls {
		return resultInfo{}, &callError{message: fmt.Sprintf("%d calls were not enough", maxCalls)}
	}
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return resultInfo{}, &callError{message: "the request could not be built"}
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return resultInfo{}, &callError{message: c.clean(noAnswer(ctx, err))}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return resultInfo{}, &callError{message: c.clean(noAnswer(ctx, err))}
	}
	fail := &callError{status: resp.StatusCode, code: resp.StatusCode, retry: retryAfter(resp.Header.Get("Retry-After"))}
	if len(body) > maxBody {
		fail.message = "the answer is too long"
		return resultInfo{}, fail
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		fail.message = fmt.Sprintf("status %d, undecodable body", resp.StatusCode)
		return resultInfo{}, fail
	}
	if !env.Success || resp.StatusCode != http.StatusOK {
		var items []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(env.Errors, &items)
		fail.message = fmt.Sprintf("status %d without a reason", resp.StatusCode)
		if len(items) > 0 {
			if items[0].Code != 0 {
				fail.code = items[0].Code
			}
			fail.message = c.clean(items[0].Message)
		}
		return resultInfo{}, fail
	}
	if len(env.Result) == 0 || string(env.Result) == "null" || json.Unmarshal(env.Result, out) != nil {
		fail.message = "the answer has another shape than expected"
		return resultInfo{}, fail
	}
	return env.Info, nil
}

func noAnswer(ctx context.Context, err error) string {
	var netErr net.Error
	switch {
	case ctx.Err() != nil:
		return "the run was out of time"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "no answer in time"
	}
	// url.Error repeats the whole address.
	if wrapped := (*url.Error)(nil); errors.As(err, &wrapped) {
		err = wrapped.Err
	}
	return "no answer: " + err.Error()
}

// clean is label for an error text. The token cannot be in one, unless Cloudflare
// repeats what it was sent.
func (c *client) clean(text string) string {
	text = strings.Map(func(r rune) rune {
		if unprintable(r) && !unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text)
	text = strings.Join(strings.Fields(text), " ") // what stands on two lines stays apart
	if c.token != "" {
		text = strings.ReplaceAll(text, c.token, "[token]")
	}
	return label(text)
}

// retryAfter reads the seconds Cloudflare sends with a 429.
func retryAfter(raw string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || seconds <= 0 {
		return 0
	}
	return min(time.Duration(seconds)*time.Second, time.Hour)
}

// itemsOf decodes the first items of a JSON list, one by one: a short text can stand
// for a much larger value. whole says that there are no more than limit.
func itemsOf[T any](raw json.RawMessage, limit int) (items []T, whole, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if start, err := dec.Token(); err != nil || start != json.Delim('[') {
		return nil, false, false
	}
	for dec.More() {
		if len(items) == limit {
			return items, false, true
		}
		var one json.RawMessage
		var item T
		if dec.Decode(&one) != nil || len(one) > maxItem || json.Unmarshal(one, &item) != nil {
			return nil, false, false
		}
		items = append(items, item)
	}
	return items, true, true
}

// list reads the pages of a list until it is whole. It reports a list as cut that is
// longer than limit, or that changed between two pages: what one page loses can move
// an item out of the next. total is what Cloudflare says the list has, 0 when it does not.
func list[T any](ctx context.Context, c *client, path string, query url.Values, size, limit int) (items []T, total int, cut bool, fail *callError) {
	if query == nil {
		query = url.Values{}
	}
	query.Set("per_page", strconv.Itoa(size))
	moved := false
	for page := 1; ; page++ {
		query.Set("page", strconv.Itoa(page))
		var raw json.RawMessage
		info, fail := c.get(ctx, path, query, &raw)
		if fail != nil {
			return nil, 0, false, fail
		}
		more, whole, ok := itemsOf[T](raw, size)
		if !ok || !whole {
			return nil, 0, false, &callError{status: http.StatusOK, code: http.StatusOK, message: "a page has another shape or size than expected"}
		}
		moved = moved || page > 1 && info.TotalCount != total
		items, total = append(items, more...), info.TotalCount
		switch {
		case len(items) > limit:
			return items[:limit], total, true, nil
		// A short page is no end: a server may give fewer than were asked for.
		case len(more) == 0, total > 0 && len(items) >= total:
			return items, total, moved, nil
		}
	}
}
