package main

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// ---------- Login rate limiter ----------

// limiter mencatat percobaan login gagal terbaru per key (di sini: alamat IP klien).
type limiter struct {
	mu     sync.Mutex
	fails  map[string][]time.Time
	max    int           // batas gagal yang diizinkan...
	window time.Duration // ...dalam rentang waktu ini
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{
		fails:  map[string][]time.Time{},
		max:    max,
		window: window,
	}
}

// recent mengembalikan daftar kegagalan yang masih berada di dalam window (pemanggil memegang lock).
func (l *limiter) recent(key string, now time.Time) []time.Time {
	var keep []time.Time
	for _, t := range l.fails[key] {
		if now.Sub(t) < l.window {
			keep = append(keep, t)
		}
	}

	if len(keep) == 0 {
		delete(l.fails, key)
	} else {
		l.fails[key] = keep
	}

	return keep
}

// blocked mengembalikan sisa waktu tunggu (0 = boleh mencoba).
func (l *limiter) blocked(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	list := l.recent(key, now)
	if len(list) < l.max {
		return 0
	}

	return list[0].Add(l.window).Sub(now)
}

func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.fails[key] = append(l.fails[key], time.Now())
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	delete(l.fails, key)
}

// 5 wrong passwords per minute per IP address.
var loginLimiter = newLimiter(5, time.Minute)

// clientIP mengambil alamat IP pemanggil. Jika berada di balik reverse proxy,
// alamat yang terbaca adalah proxy sehingga perlu membaca X-Forwarded-For.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---------- Middleware wrapped around the whole app ----------
// securityHeaders adds protective headers to every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff") // do not guess content types
		h.Set("X-Frame-Options", "DENY")           // nobody may embed our pages in a frame
		h.Set("Referrer-Policy", "same-origin")    // do not leak our URLs to other sites
		h.Set("Content-Security-Policy",           // where scripts, styles and frames may come from
			"default-src 'self'; "+
				"script-src 'self' https://cdn.jsdelivr.net 'unsafeinline'; "+
				"style-src 'self' https://cdn.jsdelivr.net 'unsafeinline'; "+
				"frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// limitBody refuses request bodies larger than 1 MB.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}
