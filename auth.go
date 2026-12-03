package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"os"
	"sync"
	"time"
)

// Set SECURE_COOKIES=1 when the site runs behind HTTPS.
var secureCookies = os.Getenv("SECURE_COOKIES") == "1"

const cookieName = "session_id"

// Session menyimpan data sesi pengguna yang sudah login di sisi server.
type Session struct {
	UserID   int
	Username string
	Role     string
	CSRF     string
	Expires  time.Time // idle timeout: pushed forward on every request
}

// A session that is not used for this long is forgotten.
var sessionTTL = 30 * time.Minute

func (s Session) IsAdmin() bool {
	return s.Role == "admin"
}

var (
	sessions   = map[string]Session{} // token -> session data
	sessionsMu sync.RWMutex           // map tidak aman diakses bersamaan tanpa mutex
)

func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// startSession membuat token baru setiap login untuk mencegah session fixation.
func startSession(w http.ResponseWriter, s Session) Session {
	token := newToken()
	s.CSRF = newToken()
	s.Expires = time.Now().Add(sessionTTL)

	sessionsMu.Lock()
	sessions[token] = s
	sessionsMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secureCookies,        // JavaScript tidak bisa membaca cookie ini
		SameSite: http.SameSiteLaxMode, // perlindungan dasar terhadap CSRF
	})
	return s

}

func currentSession(r *http.Request) (Session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return Session{}, false
	}
	sessionsMu.Lock() // a write lock: we may delete or extend the session
	defer sessionsMu.Unlock()
	s, ok := sessions[c.Value]
	if !ok {
		return Session{}, false
	}
	if time.Now().After(s.Expires) {
		delete(sessions, c.Value)
		return Session{}, false
	}
	s.Expires = time.Now().Add(sessionTTL) // activity keeps the session alive
	sessions[c.Value] = s
	return s, true
}

// cleanupSessions removes expired sessions that nobody came back for.
func cleanupSessions() {
	for range time.Tick(time.Minute) {
		now := time.Now()
		sessionsMu.Lock()
		for token, s := range sessions {
			if now.After(s.Expires) {
				delete(sessions, token)
			}
		}
		sessionsMu.Unlock()
	}
}

func endSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		sessionsMu.Lock()
		delete(sessions, c.Value)
		sessionsMu.Unlock()
	}

	// Minta browser menghapus cookie sesi.
	http.SetCookie(w, &http.Cookie{
		Name:   cookieName,
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
}

// --- Middleware ---

type protectedHandler func(w http.ResponseWriter, r *http.Request, s Session)

// csrfOK: reading is always fine; anything that changes data must carry the
// session's secret token, in a header (API) or a hidden form field (HTML).
func csrfOK(r *http.Request, s Session) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.PostFormValue("csrf")
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) == 1
}

// requireLogin: not logged in -> redirect to /login. A POST without the
// right CSRF token is refused.
func requireLogin(next protectedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := currentSession(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !csrfOK(r, s) {
			http.Error(w, "403 - Invalid or missing CSRF token.",
				http.StatusForbidden)
			return
		}
		next(w, r, s)
	}
}

// requireAdmin: logged in AND role = admin, otherwise 403.
func requireAdmin(next protectedHandler) http.HandlerFunc {
	return requireLogin(func(w http.ResponseWriter, r *http.Request, s Session) {
		if !s.IsAdmin() {
			http.Error(w, "403 - Access denied. This page is for admins only.", http.StatusForbidden)
			return
		}
		next(w, r, s)
	})
}
