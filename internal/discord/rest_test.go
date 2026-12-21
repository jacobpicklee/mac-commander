package discord

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func restFor(srv *httptest.Server) *REST {
	return newREST(srv.URL, []byte("t0ken"), nil)
}

func TestRESTBucketWaitsWhenRemainingIsZero(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Header().Set("X-RateLimit-Bucket", "b1")
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset-After", "0.3")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	r := restFor(srv)
	ctx := context.Background()
	start := time.Now()
	if err := r.EditMessage(ctx, "c1", "m1", text("a")); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("first call should not wait")
	}
	if err := r.EditMessage(ctx, "c1", "m1", text("b")); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 280*time.Millisecond {
		t.Errorf("second call after %v: the bucket was empty for 300 ms", d)
	}
	// A different channel is a different bucket: no wait.
	t0 := time.Now()
	if err := r.EditMessage(ctx, "c2", "m1", text("c")); err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) > 200*time.Millisecond {
		t.Error("another channel must not wait on c1's bucket")
	}
}

func TestREST429RetriesAfterRetryAfter(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"retry_after":0.25,"global":false,"message":"slow down"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"9"}`))
	}))
	defer srv.Close()
	r := restFor(srv)
	start := time.Now()
	m, err := r.PostMessage(context.Background(), "c", text("x"))
	if err != nil || m.ID != "9" {
		t.Fatalf("post: %v %v", m, err)
	}
	d := time.Since(start)
	if d < 240*time.Millisecond || d > 900*time.Millisecond { // body's 0.25 s, not the header's 1 s
		t.Errorf("waited %v, want about 250 ms", d)
	}
	if n.Load() != 2 {
		t.Errorf("requests = %d, want 2", n.Load())
	}
}

func TestREST429ThreeTimesReturnsError(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"retry_after":0.01}`))
	}))
	defer srv.Close()
	err := restFor(srv).EditMessage(context.Background(), "c", "m", text("x"))
	if !IsStatus(err, 429) {
		t.Fatalf("err = %v, want a 429", err)
	}
	if n.Load() != 4 { // the call and 3 retries
		t.Errorf("requests = %d, want 4", n.Load())
	}
}

func TestRESTGlobal429BlocksOtherRoutes(t *testing.T) {
	var first atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/messages/m1") && first.CompareAndSwap(false, true) {
			w.Header().Set("X-RateLimit-Global", "true")
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"retry_after":0.3,"global":true}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	r := restFor(srv)
	ctx := context.Background()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = r.EditMessage(ctx, "c1", "m1", text("x")) }()
	time.Sleep(80 * time.Millisecond) // let the 429 land
	t0 := time.Now()
	if err := r.EditMessage(ctx, "c9", "m9", text("y")); err != nil { // a different route and channel
		t.Fatal(err)
	}
	if d := time.Since(t0); d < 150*time.Millisecond {
		t.Errorf("other route answered after %v; the global gate should hold it for ~300 ms", d)
	}
	wg.Wait()
}

func TestRESTSharedScope429DoesNotCountAsInvalid(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) <= 3 {
			w.Header().Set("X-RateLimit-Scope", "shared")
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"retry_after":0.001}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	r := restFor(srv)
	_ = r.EditMessage(context.Background(), "c", "m", text("x"))
	r.lim.mu.Lock()
	got := len(r.lim.invalid)
	r.lim.mu.Unlock()
	if got != 0 {
		t.Errorf("invalid-request counter = %d, shared 429s must not count", got)
	}
}

func TestRESTInvalidCeilingHaltsRequests(t *testing.T) {
	l := newLimiter()
	now := time.Now()
	for i := 0; i < invalidCeiling; i++ {
		l.mu.Lock()
		l.noteInvalidLocked(now)
		l.mu.Unlock()
	}
	if err := l.wait(context.Background(), "GET /x -"); err != ErrRESTHalted {
		t.Errorf("wait = %v, want ErrRESTHalted", err)
	}
}

func TestREST401IsNotRetriedAndNotifies(t *testing.T) {
	var n, hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bot t0ken" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"code":0,"message":"401: Unauthorized"}`))
	}))
	defer srv.Close()
	r := restFor(srv)
	r.onUnauthorized = func() { n.Add(1) }
	_, err := r.Me(context.Background())
	if !IsStatus(err, 401) || n.Load() != 1 || hits.Load() != 1 {
		t.Errorf("err=%v notified=%d hits=%d", err, n.Load(), hits.Load())
	}
	if strings.Contains(err.Error(), "t0ken") {
		t.Error("the token leaked into an error")
	}
}

func TestRESTInteractionCallbackSendsNoBotToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("interaction callbacks must not carry the bot token")
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	ix := &Interaction{ID: "1", Token: "SECRET-INTERACTION-TOKEN"}
	err := restFor(srv).Respond(context.Background(), ix, interactionResponse{Type: 4})
	if err != nil {
		t.Fatal(err)
	}
}

func TestREST5xxRetriesIdempotentButNotCreates(t *testing.T) {
	var gets, posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			if gets.Add(1) < 2 {
				w.WriteHeader(502)
				return
			}
			_, _ = w.Write([]byte(`{"id":"1"}`))
			return
		}
		posts.Add(1)
		w.WriteHeader(500)
	}))
	defer srv.Close()
	r := restFor(srv)
	if u, err := r.Me(context.Background()); err != nil || u.ID != "1" {
		t.Errorf("GET after a 502: %v %v", u, err)
	}
	if _, err := r.PostMessage(context.Background(), "c", text("x")); err == nil {
		t.Error("POST 500 should fail")
	}
	if posts.Load() != 1 {
		t.Errorf("a POST that creates was sent %d times; it must not be retried", posts.Load())
	}
}

func TestRESTBucketSharedAcrossRoutes(t *testing.T) {
	l := newLimiter()
	h := http.Header{}
	h.Set("X-RateLimit-Bucket", "shared-bucket")
	h.Set("X-RateLimit-Remaining", "0")
	h.Set("X-RateLimit-Reset-After", "0.2")
	k1, k2 := "PATCH /channels/{channel}/messages/{message} c1", "DELETE /channels/{channel}/messages/{message} c1"
	_ = l.wait(context.Background(), k1)
	l.done(k1, h, 200, time.Now())
	// k2 has no state of its own yet; once it learns the same bucket id it shares the wait.
	_ = l.wait(context.Background(), k2)
	l.done(k2, h, 200, time.Now())
	start := time.Now()
	if err := l.wait(context.Background(), k1); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Error("routes in one bucket must share the reset time")
	}
	l.done(k1, nil, 0, time.Now())
}
