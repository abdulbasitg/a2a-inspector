// Copyright 2026 The A2A Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

// authServer is an OAuth authorization server for tests. It issues tokens
// "access-token-<n>" that last expiresIn seconds.
type authServer struct {
	*httptest.Server
	mu        sync.Mutex
	issued    int
	expiresIn int
	// refuse, if set, is the error the token endpoint answers with.
	refuse string
	// redirect, if set, is where the token endpoint redirects to.
	redirect string
	// challenge is the PKCE challenge of the code "good-code".
	challenge, redirectURI string
	requests               []url.Values
}

func newAuthServer(t *testing.T) *authServer {
	t.Helper()
	as := &authServer{expiresIn: 3600}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"authorization_endpoint": as.URL + "/authorize", "token_endpoint": as.URL + "/token", "scopes_supported": []string{"openid", "agent"},
		})
	})
	mux.HandleFunc("POST /token", as.token)
	as.Server = httptest.NewServer(mux)
	t.Cleanup(as.Close)
	return as
}

func (as *authServer) token(w http.ResponseWriter, r *http.Request) {
	as.mu.Lock()
	defer as.mu.Unlock()
	_ = r.ParseForm()
	as.requests = append(as.requests, r.PostForm)
	if as.redirect != "" {
		http.Redirect(w, r, as.redirect, http.StatusTemporaryRedirect)
		return
	}
	fail := func(code string) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": code, "error_description": "no token for you"})
	}
	if as.refuse != "" {
		fail(as.refuse)
		return
	}
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	switch r.PostForm.Get("grant_type") {
	case "client_credentials":
		if id != "robot" || secret != "robot-secret" {
			fail("invalid_client")
			return
		}
	case "authorization_code":
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if id != "public" || r.PostForm.Get("code") != "good-code" || r.PostForm.Get("redirect_uri") != as.redirectURI ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != as.challenge {
			fail("invalid_grant")
			return
		}
	case "refresh_token":
		if r.PostForm.Get("refresh_token") != "refresh-token" {
			fail("invalid_grant")
			return
		}
	}
	as.issued++
	tok := map[string]any{"access_token": fmt.Sprintf("access-token-%04d", as.issued), "token_type": "bearer", "expires_in": as.expiresIn, "scope": "agent"}
	if r.PostForm.Get("grant_type") != "client_credentials" {
		tok["refresh_token"] = "refresh-token"
	}
	writeJSON(w, http.StatusOK, tok)
}

func (as *authServer) set(change func()) {
	as.mu.Lock()
	defer as.mu.Unlock()
	change()
}

// authAgent answers messages and records the Authorization headers it gets.
func authAgent(t *testing.T) (agentURL string, seen func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(messageResult))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

func clientCredentials(as *authServer, secret string) string {
	return `{"grant":"clientCredentials","tokenUrl":"` + as.URL + `/token","clientId":"robot","clientSecret":{"value":"` + secret + `"},"scopes":["agent"],"audience":"https://api.example.com"}`
}

func oauthConnection(agentURL, ref string) string {
	return `{"interface":{"url":"` + agentURL + `","protocolBinding":"JSONRPC","protocolVersion":"1.0"},"auth":{"oauth2":{"token":"` + ref + `"}}}`
}

func postRequest(target, body string) request {
	return request{method: http.MethodPost, target: target, body: body, cookie: true}
}

func TestOAuthClientCredentials(t *testing.T) {
	as := newAuthServer(t)
	agentURL, seen := authAgent(t)
	s := newServer(t, Options{})
	w := s.do(postRequest("/api/oauth/tokens", clientCredentials(as, "robot-secret")))
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "access-token") || strings.Contains(w.Body.String(), "robot-secret") {
		t.Fatalf("POST /api/oauth/tokens = %d %s, want a token without its value or the secret", w.Code, w.Body)
	}
	v := decodeBody[oauthView](t, w)
	if v.Status != oauthReady || !v.Renewable || v.ExpiresAt == nil || v.Scope != "agent" || v.ClientSecret == nil {
		t.Errorf("token = %+v", v)
	}
	if last := as.requests[len(as.requests)-1]; last.Get("scope") != "agent" || last.Get("audience") != "https://api.example.com" {
		t.Errorf("token request = %v", last)
	}

	conn := s.connect(t, oauthConnection(agentURL, v.Ref))
	if conn.Auth == nil || conn.Auth.Type != "oauth2" || conn.Auth.Secret.Ref != v.Ref {
		t.Errorf("auth = %+v", conn.Auth)
	}
	s.send(t, conn.ID, `{"compose":{"text":"hi"}}`)
	if got := seen(); !slices.Equal(got, []string{"Bearer access-token-0001"}) {
		t.Errorf("Authorization = %q", got)
	}

	// Neither the token nor the client secret shows in the traffic.
	recorded, _, cancel := s.local.traffic.Subscribe(nil)
	cancel()
	log, err := json.Marshal(recorded)
	if err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 1 || strings.Contains(string(log), "access-token") || strings.Contains(string(log), "robot-secret") {
		t.Errorf("traffic = %s", log)
	}
}

func TestOAuthClientCredentialsRenewal(t *testing.T) {
	as := newAuthServer(t)
	// The oauth2 package renews tokens ten seconds before they expire.
	as.expiresIn = 1
	agentURL, seen := authAgent(t)
	s := newServer(t, Options{})
	v := decodeBody[oauthView](t, s.do(postRequest("/api/oauth/tokens", clientCredentials(as, "robot-secret"))))
	as.set(func() { as.expiresIn = 3600 })
	conn := s.connect(t, oauthConnection(agentURL, v.Ref))
	s.send(t, conn.ID, `{"compose":{"text":"hi"}}`)
	if got := seen(); !slices.Equal(got, []string{"Bearer access-token-0002"}) {
		t.Errorf("Authorization = %q, want the renewed token", got)
	}
}

func TestOAuthTokenErrors(t *testing.T) {
	as := newAuthServer(t)
	s := newServer(t, Options{})
	const code = `"grant":"authorizationCode","clientId":"public"`
	tests := []struct {
		name, body string
		status     int
		want       string
	}{
		{"unknown grant", `{"grant":"password"}`, http.StatusBadRequest, `\"clientCredentials\" or`},
		{"no token URL", `{` + code + `,"authorizationUrl":"https://as.example.com/authorize"}`, http.StatusBadRequest, "token URL has to be"},
		{"script as authorization URL", `{` + code + `,"tokenUrl":"https://as.example.com/token","authorizationUrl":"javascript:alert(1)"}`, http.StatusBadRequest, "authorization URL has to be"},
		{"no client ID", `{"grant":"clientCredentials","tokenUrl":"https://as.example.com/token"}`, http.StatusBadRequest, "client ID is required"},
		{"no client secret", `{"grant":"clientCredentials","tokenUrl":"https://as.example.com/token","clientId":"x"}`, http.StatusBadRequest, "needs a client secret"},
		{"wrong client secret", clientCredentials(as, "wrong"), http.StatusBadGateway, "invalid_client: no token for you"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := s.do(postRequest("/api/oauth/tokens", tt.body))
			if w.Code != tt.status || !strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("POST /api/oauth/tokens = %d %s, want %d with %q", w.Code, w.Body, tt.status, tt.want)
			}
		})
	}

	t.Run("redirecting token endpoint", func(t *testing.T) {
		other, seen := authAgent(t)
		as.set(func() { as.redirect = other })
		w := s.do(postRequest("/api/oauth/tokens", clientCredentials(as, "robot-secret")))
		if w.Code != http.StatusBadGateway || len(seen()) != 0 {
			t.Errorf("POST = %d %s, want an error and no request to the other server", w.Code, w.Body)
		}
	})
	t.Run("unknown token", func(t *testing.T) {
		w := s.do(postRequest("/api/connections", oauthConnection("http://127.0.0.1:1", "oauth-99")))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "unknown OAuth token") {
			t.Errorf("POST /api/connections = %d %s", w.Code, w.Body)
		}
	})
}

const signIn = `{"grant":"authorizationCode","authorizationUrl":"%[1]s/authorize?tenant=a","tokenUrl":"%[1]s/token","clientId":"public","scopes":["openid","agent"],"resource":"https://agent.example.com"}`

// startSignIn starts a sign-in with do and has the authorization server
// expect it; it returns the grant and the state.
func startSignIn(t *testing.T, as *authServer, do func(request) *httptest.ResponseRecorder, origin string) (oauthView, string) {
	t.Helper()
	req := postRequest("/api/oauth/tokens", fmt.Sprintf(signIn, as.URL))
	req.headers = map[string]string{"Origin": origin}
	w := do(req)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST /api/oauth/tokens = %d %s", w.Code, w.Body)
	}
	v := decodeBody[oauthView](t, w)
	u, err := url.Parse(v.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	want := map[string]string{
		"tenant": "a", "response_type": "code", "client_id": "public", "scope": "openid agent", "code_challenge_method": "S256",
		"redirect_uri": origin + "/oauth/callback", "resource": "https://agent.example.com",
	}
	for name, value := range want {
		if q.Get(name) != value {
			t.Errorf("authorization request: %s = %q, want %q", name, q.Get(name), value)
		}
	}
	if v.Status != oauthPending || len(q.Get("state")) < 20 {
		t.Errorf("grant = %+v", v)
	}
	as.set(func() { as.challenge, as.redirectURI = q.Get("code_challenge"), q.Get("redirect_uri") })
	return v, q.Get("state")
}

func TestOAuthAuthorizationCode(t *testing.T) {
	as := newAuthServer(t)
	as.expiresIn = 1
	agentURL, seen := authAgent(t)
	s := newServer(t, Options{})
	v, state := startSignIn(t, as, s.do, "http://"+testHost)

	// The token can't be used before the user signed in.
	if w := s.do(postRequest("/api/connections", oauthConnection(agentURL, v.Ref))); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "isn't complete") {
		t.Errorf("connecting early = %d %s", w.Code, w.Body)
	}
	if w := s.do(postRequest("/api/oauth/callback", `{"state":"wrong","code":"good-code"}`)); w.Code != http.StatusBadRequest {
		t.Errorf("callback with a wrong state = %d %s, want 400", w.Code, w.Body)
	}
	callback := postRequest("/api/oauth/callback", `{"state":"`+state+`","code":"good-code"}`)
	w := s.do(callback)
	if done := decodeBody[oauthView](t, w); w.Code != http.StatusOK || done.Status != oauthReady || !done.Renewable || strings.Contains(w.Body.String(), "refresh-token") {
		t.Fatalf("callback = %d %s", w.Code, w.Body)
	}
	if w := s.do(callback); w.Code != http.StatusBadRequest {
		t.Errorf("repeated callback = %d %s, want 400", w.Code, w.Body)
	}
	if got := decodeBody[oauthView](t, s.do(request{target: "/api/oauth/tokens/" + v.Ref, cookie: true})); got.Status != oauthReady || got.AuthorizationURL != "" {
		t.Errorf("grant = %+v", got)
	}

	// The token expired, so the refresh token gets another one.
	as.set(func() { as.expiresIn = 3600 })
	conn := s.connect(t, oauthConnection(agentURL, v.Ref))
	s.send(t, conn.ID, `{"compose":{"text":"hi"}}`)
	if got := seen(); !slices.Equal(got, []string{"Bearer access-token-0002"}) {
		t.Errorf("Authorization = %q, want the refreshed token", got)
	}
}

func TestOAuthRefreshFailure(t *testing.T) {
	as := newAuthServer(t)
	as.expiresIn = 1
	agentURL, seen := authAgent(t)
	s := newServer(t, Options{})
	v, state := startSignIn(t, as, s.do, "http://"+testHost)
	s.do(postRequest("/api/oauth/callback", `{"state":"`+state+`","code":"good-code"}`))
	conn := s.connect(t, oauthConnection(agentURL, v.Ref))
	as.set(func() { as.refuse = "invalid_grant" })
	w := s.do(postRequest("/api/connections/"+conn.ID+"/messages:send", `{"compose":{"text":"hi"}}`))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") || len(seen()) != 0 {
		t.Errorf("send = %d %s, want why the token couldn't be renewed", w.Code, w.Body)
	}
}

func TestOAuthDeniedSignIn(t *testing.T) {
	as := newAuthServer(t)
	s := newServer(t, Options{})
	for _, tt := range []struct{ params, want string }{
		{`"error":"access_denied","errorDescription":"The user said no"`, "access_denied: The user said no"},
		{`"code":"bad-code"`, "invalid_grant"},
		{`"code":""`, "sent no code"},
	} {
		_, state := startSignIn(t, as, s.do, "http://"+testHost)
		v := decodeBody[oauthView](t, s.do(postRequest("/api/oauth/callback", `{"state":"`+state+`",`+tt.params+`}`)))
		if v.Status != oauthFailed || !strings.Contains(v.Error, tt.want) {
			t.Errorf("callback with %s = %+v, want %q", tt.params, v, tt.want)
		}
	}
}

// Nobody can have someone else complete their sign-in on a shared inspector:
// the state is only good in the session that started it.
func TestOAuthHostedSessions(t *testing.T) {
	as := newAuthServer(t)
	s := newHosted(t, Limits{})
	attacker, victim := &browser{s: s}, &browser{s: s}
	victim.do(request{target: "/api/config"})
	v, state := startSignIn(t, as, attacker.do, "https://inspector.example.com")
	callback := request{method: http.MethodPost, target: "/api/oauth/callback", body: `{"state":"` + state + `","code":"good-code"}`}
	if w := victim.do(callback); w.Code != http.StatusBadRequest {
		t.Errorf("callback in another session = %d %s, want 400", w.Code, w.Body)
	}
	if w := victim.do(request{target: "/api/oauth/tokens/" + v.Ref}); w.Code != http.StatusNotFound {
		t.Errorf("another session's token = %d %s, want 404", w.Code, w.Body)
	}
	if w := attacker.do(callback); w.Code != http.StatusOK {
		t.Errorf("callback in the session = %d %s", w.Code, w.Body)
	}
}

func TestOAuthDiscover(t *testing.T) {
	as := newAuthServer(t)
	s := newServer(t, Options{})
	for _, u := range []string{as.URL, as.URL + "/", as.URL + "/.well-known/openid-configuration"} {
		w := s.do(postRequest("/api/oauth/discover", `{"url":"`+u+`"}`))
		if w.Code != http.StatusOK {
			t.Fatalf("discover %s = %d %s", u, w.Code, w.Body)
		}
		if got := decodeBody[oauthDiscoverResponse](t, w); got.TokenURL != as.URL+"/token" || got.AuthorizationURL != as.URL+"/authorize" || len(got.Scopes) != 2 {
			t.Errorf("discover %s = %+v", u, got)
		}
	}
	if w := s.do(postRequest("/api/oauth/discover", `{"url":"`+as.URL+`/other"}`)); w.Code != http.StatusBadGateway {
		t.Errorf("discover without metadata = %d %s, want 502", w.Code, w.Body)
	}
	got, err := oauthMetadataURLs("id.example.com/realms/a/")
	want := []string{"https://id.example.com/.well-known/oauth-authorization-server/realms/a", "https://id.example.com/realms/a/.well-known/openid-configuration"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("oauthMetadataURLs() = %q, %v, want %q", got, err, want)
	}
}
