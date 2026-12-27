package reputation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type fakePost struct {
	calls int
	resp  string
	code  int
	err   error
	body  string
}

func (f *fakePost) post(_ context.Context, path string, payload any) (*http.Response, error) {
	f.calls++
	if path != Path {
		panic(path)
	}
	b, _ := json.Marshal(payload)
	f.body = string(b)
	if f.err != nil {
		return nil, f.err
	}
	code := f.code
	if code == 0 {
		code = 200
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(f.resp))}, nil
}

func TestHostsAsksOnceAndCaches(t *testing.T) {
	f := &fakePost{resp: `{"group":"g","hosts":{"` + A + `":1}}`}
	c := &Client{Post: f.post}
	n, ok := c.Hosts(context.Background(), strings.ToUpper(A))
	if !ok || n != 1 || !strings.Contains(f.body, A) {
		t.Fatalf("n=%d ok=%v body=%s", n, ok, f.body)
	}
	if n, ok := c.Hosts(context.Background(), A); !ok || n != 1 || f.calls != 1 {
		t.Fatalf("cache: n=%d ok=%v calls=%d", n, ok, f.calls)
	}
}

func TestHashTheServerDoesNotKnowIsZero(t *testing.T) {
	f := &fakePost{resp: `{"hosts":{}}`}
	c := &Client{Post: f.post}
	if n, ok := c.Hosts(context.Background(), A); !ok || n != 0 {
		t.Fatalf("n=%d ok=%v", n, ok)
	}
}

func TestFailuresAreUnknownAndBackOff(t *testing.T) {
	f := &fakePost{err: errors.New("offline")}
	now := time.Unix(1000, 0)
	c := &Client{Post: f.post, now: func() time.Time { return now }}
	if _, ok := c.Hosts(context.Background(), A); ok {
		t.Fatal("offline must be unknown")
	}
	if _, ok := c.Hosts(context.Background(), A); ok || f.calls != 1 {
		t.Fatalf("no retry within the back-off: calls=%d", f.calls)
	}
	now = now.Add(2 * time.Minute)
	f.err, f.resp = nil, `{"hosts":{"`+A+`":4}}`
	if n, ok := c.Hosts(context.Background(), A); !ok || n != 4 || f.calls != 2 {
		t.Fatalf("after back-off: n=%d ok=%v calls=%d", n, ok, f.calls)
	}
	f2 := &fakePost{code: 403}
	if _, ok := (&Client{Post: f2.post}).Hosts(context.Background(), A); ok {
		t.Fatal("an error status must be unknown")
	}
	if _, ok := (&Client{Post: f2.post}).Hosts(context.Background(), "nothex"); ok || f2.calls != 1 {
		t.Fatal("a malformed hash is not asked about")
	}
}
