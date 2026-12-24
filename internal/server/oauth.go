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
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a2aproject/a2a-inspector/internal/traffic"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const (
	grantClientCredentials = "clientCredentials"
	grantAuthorizationCode = "authorizationCode"

	// Statuses of an OAuth grant.
	oauthPending = "pending"
	oauthReady   = "ready"
	oauthFailed  = "failed"

	// oauthCallbackPath is where authorization servers send the browser back
	// to. The page there passes the code on to POST /api/oauth/callback.
	oauthCallbackPath = "/oauth/callback"
	// oauthTimeout bounds each request to an authorization server.
	oauthTimeout = 30 * time.Second
	// oauthSignInTimeout is how long the user has to sign in.
	oauthSignInTimeout = 10 * time.Minute
	// maxOAuthMetadataSize bounds an authorization server's metadata.
	maxOAuthMetadataSize = 1 << 20
)

// oauthRequest asks for an access token.
type oauthRequest struct {
	// Grant is "clientCredentials" or "authorizationCode".
	Grant            string `json:"grant"`
	AuthorizationURL string `json:"authorizationUrl,omitempty"`
	TokenURL         string `json:"tokenUrl"`
	ClientID         string `json:"clientId"`
	// ClientSecret is left out for public clients.
	ClientSecret *secretInput `json:"clientSecret,omitempty"`
	// ClientAuth is how the client authenticates at the token endpoint:
	// "basic", "post", or "" to find out.
	ClientAuth string   `json:"clientAuth,omitempty"`
	Scopes     []string `json:"scopes,omitempty"`
	// Audience and Resource name the API the token is for: the first as
	// some servers expect it, the second as RFC 8707 defines it.
	Audience string `json:"audience,omitempty"`
	Resource string `json:"resource,omitempty"`
}

// oauthView is how the UI sees a grant: never its tokens.
type oauthView struct {
	Ref string `json:"ref"`
	// Status is "pending" while the user signs in, "ready" or "failed".
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	// AuthorizationURL is where the user signs in, while pending.
	AuthorizationURL string `json:"authorizationUrl,omitempty"`
	// ClientSecret refers to the stored client secret.
	ClientSecret *secretView `json:"clientSecret,omitempty"`
	Masked       string      `json:"masked,omitempty"`
	ExpiresAt    *time.Time  `json:"expiresAt,omitempty"`
	// Scope is what the server granted, if it says so.
	Scope string `json:"scope,omitempty"`
	// Renewable is set when the inspector can get a new token without the user.
	Renewable bool `json:"renewable"`
}

// oauthGrant is an access token the inspector got, or is getting, from an
// authorization server, and the means to renew it.
type oauthGrant struct {
	ref          string
	clientSecret *secretView
	renewable    bool

	// These are for the authorization code grant.
	config   *oauth2.Config
	state    string
	verifier string
	options  []oauth2.AuthCodeOption
	authURL  string
	started  time.Time

	mu     sync.Mutex
	status string
	err    string
	source oauth2.TokenSource
	last   *oauth2.Token
}

// token returns a valid access token, renewing the last one if it expired.
func (g *oauthGrant) token() (*oauth2.Token, error) {
	g.mu.Lock()
	source, status := g.source, g.status
	g.mu.Unlock()
	if status != oauthReady {
		return nil, errors.New("the OAuth sign-in isn't complete; get a token first")
	}
	tok, err := source.Token()
	if err != nil {
		return nil, fmt.Errorf("couldn't renew the OAuth token, get a new one: %w", oauthError(err))
	}
	g.mu.Lock()
	g.last = tok
	g.mu.Unlock()
	return tok, nil
}

// ready makes the grant usable with its first token.
func (g *oauthGrant) ready(tok *oauth2.Token, source oauth2.TokenSource) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status, g.source, g.last = oauthReady, source, tok
	g.renewable = g.renewable || tok.RefreshToken != ""
}

func (g *oauthGrant) fail(msg string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status, g.err = oauthFailed, msg
}

func (g *oauthGrant) view() oauthView {
	g.mu.Lock()
	defer g.mu.Unlock()
	v := oauthView{Ref: g.ref, Status: g.status, Error: g.err, ClientSecret: g.clientSecret, Renewable: g.renewable}
	if g.status == oauthPending {
		if time.Since(g.started) > oauthSignInTimeout {
			v.Status, v.Error = oauthFailed, "The sign-in took too long. Try again."
		} else {
			v.AuthorizationURL = g.authURL
		}
	}
	if g.last != nil {
		v.Masked = mask(g.last.AccessToken)
		v.Scope, _ = g.last.Extra("scope").(string)
		if !g.last.Expiry.IsZero() {
			expiry := g.last.Expiry.UTC()
			v.ExpiresAt = &expiry
		}
	}
	return v
}

// oauthGrants keeps the OAuth grants of the session in memory.
type oauthGrants struct {
	mu    sync.Mutex
	next  int
	items map[string]*oauthGrant
}

func newOAuthGrants() *oauthGrants { return &oauthGrants{items: map[string]*oauthGrant{}} }

// add keeps a grant and gives it its reference. It forgets sign-ins that
// weren't completed, which nothing can refer to.
func (gs *oauthGrants) add(g *oauthGrant) {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	for ref, old := range gs.items {
		if old.view().Status == oauthFailed {
			delete(gs.items, ref)
		}
	}
	gs.next++
	g.ref = "oauth-" + strconv.Itoa(gs.next)
	gs.items[g.ref] = g
}

func (gs *oauthGrants) get(ref string) (*oauthGrant, error) {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	g, ok := gs.items[ref]
	if !ok {
		return nil, fmt.Errorf("unknown OAuth token %q; get a new one", ref)
	}
	return g, nil
}

// claim returns the sign-in in progress with the state, once: a state is
// good for a single callback.
func (gs *oauthGrants) claim(state string) *oauthGrant {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if state == "" {
		return nil
	}
	for _, g := range gs.items {
		if subtle.ConstantTimeCompare([]byte(g.state), []byte(state)) == 1 {
			g.state = ""
			if g.view().Status != oauthPending {
				return nil
			}
			return g
		}
	}
	return nil
}

// oauthContext makes the oauth2 package use the session's own client. The
// context lasts as long as the session, since token sources keep it to renew
// tokens; the client's timeout bounds each request.
func (sess *session) oauthContext() context.Context {
	return context.WithValue(sess.ctx, oauth2.HTTPClient, sess.oauthClient)
}

// newOAuthClient returns the client for token requests. They aren't in the
// traffic log, because their bodies hold client secrets, codes and tokens,
// and don't follow redirects, which would take those elsewhere.
func newOAuthClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport:     transport,
		Timeout:       oauthTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// oauthError describes an error of a token request without the response's
// body, which isn't the inspector's to show.
func oauthError(err error) error {
	var re *oauth2.RetrieveError
	switch {
	case !errors.As(err, &re):
		return err
	case re.ErrorCode != "" && re.ErrorDescription != "":
		return fmt.Errorf("the token endpoint answered %s: %s", re.ErrorCode, re.ErrorDescription)
	case re.ErrorCode != "":
		return fmt.Errorf("the token endpoint answered %s", re.ErrorCode)
	case re.Response != nil:
		return fmt.Errorf("the token endpoint answered %s", re.Response.Status)
	}
	return errors.New("the token endpoint answered with an error")
}

// oauthURL checks an endpoint of an authorization server.
func oauthURL(name, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Fragment != "" {
		return "", fmt.Errorf("the %s has to be an absolute http or https URL", name)
	}
	return u.String(), nil
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	var req oauthRequest
	if !decodeRequest(w, r, &req) {
		return
	}
	g, cc, err := newOAuthGrant(sess, req, externalOrigin(r)+oauthCallbackPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, capitalize(err.Error())+".")
		return
	}
	if cc != nil {
		source := cc.TokenSource(sess.oauthContext())
		tok, err := source.Token()
		if err != nil {
			writeError(w, http.StatusBadGateway, "Couldn't get a token: "+oauthError(err).Error()+".")
			return
		}
		g.ready(tok, source)
	}
	sess.oauth.add(g)
	writeJSON(w, http.StatusCreated, g.view())
}

// newOAuthGrant checks a request for a token. For the client credentials
// grant it also returns the config to get the token with.
func newOAuthGrant(sess *session, req oauthRequest, redirectURL string) (*oauthGrant, *clientcredentials.Config, error) {
	if req.Grant != grantClientCredentials && req.Grant != grantAuthorizationCode {
		return nil, nil, fmt.Errorf(`"grant" is %q or %q`, grantClientCredentials, grantAuthorizationCode)
	}
	tokenURL, err := oauthURL("token URL", req.TokenURL)
	if err != nil {
		return nil, nil, err
	}
	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		return nil, nil, errors.New("the client ID is required")
	}
	style, ok := map[string]oauth2.AuthStyle{"": oauth2.AuthStyleAutoDetect, "basic": oauth2.AuthStyleInHeader, "post": oauth2.AuthStyleInParams}[req.ClientAuth]
	if !ok {
		return nil, nil, errors.New(`"clientAuth" is "basic", "post" or empty`)
	}
	g := &oauthGrant{status: oauthPending, started: time.Now()}
	secret := ""
	if req.ClientSecret != nil {
		sv, err := sess.secrets.store(*req.ClientSecret)
		if err != nil {
			return nil, nil, fmt.Errorf("client secret: %w", err)
		}
		if secret, err = sess.secrets.resolve(sv.Ref); err != nil {
			return nil, nil, err
		}
		g.clientSecret = &sv
	}
	if secret == "" {
		// A public client only names itself, in the body.
		style = oauth2.AuthStyleInParams
	}
	extra := url.Values{}
	for name, v := range map[string]string{"audience": req.Audience, "resource": req.Resource} {
		if v = strings.TrimSpace(v); v != "" {
			extra.Set(name, v)
		}
	}

	if req.Grant == grantClientCredentials {
		if secret == "" {
			return nil, nil, errors.New("the client credentials grant needs a client secret")
		}
		g.renewable = true
		return g, &clientcredentials.Config{
			ClientID: clientID, ClientSecret: secret, TokenURL: tokenURL, Scopes: req.Scopes, EndpointParams: extra, AuthStyle: style,
		}, nil
	}

	authURL, err := oauthURL("authorization URL", req.AuthorizationURL)
	if err != nil {
		return nil, nil, err
	}
	g.config = &oauth2.Config{
		ClientID: clientID, ClientSecret: secret, Scopes: req.Scopes, RedirectURL: redirectURL,
		Endpoint: oauth2.Endpoint{AuthURL: authURL, TokenURL: tokenURL, AuthStyle: style},
	}
	for name := range extra {
		g.options = append(g.options, oauth2.SetAuthURLParam(name, extra.Get(name)))
	}
	g.state, g.verifier = randomString(32), oauth2.GenerateVerifier()
	g.authURL = g.config.AuthCodeURL(g.state, append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(g.verifier)}, g.options...)...)
	return g, nil, nil
}

func (s *Server) handleGetOAuthToken(w http.ResponseWriter, r *http.Request) {
	g, err := sessionOf(r).oauth.get(r.PathValue("ref"))
	if err != nil {
		writeError(w, http.StatusNotFound, capitalize(err.Error())+".")
		return
	}
	writeJSON(w, http.StatusOK, g.view())
}

// oauthCallback is what an authorization server added to the redirect.
type oauthCallback struct {
	State            string `json:"state"`
	Code             string `json:"code,omitempty"`
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"errorDescription,omitempty"`
}

// handleOAuthCallback completes a sign-in. It's called by the callback page
// rather than being the redirect's target, so the browser sends the session
// cookie, which is SameSite=Strict, and only the session that started a
// sign-in can complete it: nobody can have someone else sign in for them
// with a link to the authorization server.
func (s *Server) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	var req oauthCallback
	if !decodeRequest(w, r, &req) {
		return
	}
	g := sess.oauth.claim(req.State)
	if g == nil {
		writeError(w, http.StatusBadRequest, "This sign-in isn't one the inspector is waiting for in this session. Start again from the inspector.")
		return
	}
	switch {
	case req.Error != "":
		msg := "The authorization server answered " + req.Error
		if req.ErrorDescription != "" {
			msg += ": " + req.ErrorDescription
		}
		g.fail(msg)
	case req.Code == "":
		g.fail("The authorization server sent no code.")
	default:
		ctx := sess.oauthContext()
		tok, err := g.config.Exchange(ctx, req.Code, append([]oauth2.AuthCodeOption{oauth2.VerifierOption(g.verifier)}, g.options...)...)
		if err != nil {
			g.fail("Couldn't get a token: " + oauthError(err).Error() + ".")
		} else {
			g.ready(tok, g.config.TokenSource(ctx, tok))
		}
	}
	writeJSON(w, http.StatusOK, g.view())
}

// handleOAuthCallbackPage serves the page authorization servers redirect to.
func (s *Server) handleOAuthCallbackPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFileFS(w, r, s.opts.UI, "oauth-callback.html")
}

// externalOrigin is the inspector's origin as the browser sees it, also
// behind an https front end. sameOrigin has checked the Origin header.
func externalOrigin(r *http.Request) string {
	if origin := r.Header.Get("Origin"); origin != "" {
		return origin
	}
	return "http://" + r.Host
}

type oauthDiscoverRequest struct {
	// URL is an issuer, or the full URL of its metadata.
	URL string `json:"url"`
}

type oauthDiscoverResponse struct {
	MetadataURL      string   `json:"metadataUrl"`
	AuthorizationURL string   `json:"authorizationUrl,omitempty"`
	TokenURL         string   `json:"tokenUrl"`
	Scopes           []string `json:"scopes"`
}

// oauthMetadataURLs lists where the metadata of an issuer can be: at the
// well-known URLs of RFC 8414 and OpenID Connect Discovery. A URL that is
// one already stays as it is.
func oauthMetadataURLs(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	issuer, err := oauthURL("issuer", raw)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	if strings.Contains(u.Path, "/.well-known/") {
		return []string{issuer}, nil
	}
	origin, path := u.Scheme+"://"+u.Host, strings.TrimRight(u.EscapedPath(), "/")
	return []string{
		origin + "/.well-known/oauth-authorization-server" + path,
		origin + path + "/.well-known/openid-configuration",
	}, nil
}

func (s *Server) handleOAuthDiscover(w http.ResponseWriter, r *http.Request) {
	var req oauthDiscoverRequest
	if !decodeRequest(w, r, &req) {
		return
	}
	urls, err := oauthMetadataURLs(req.URL)
	if err != nil {
		writeError(w, http.StatusBadRequest, capitalize(err.Error())+".")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), oauthTimeout)
	defer cancel()
	for _, u := range urls {
		var resp *oauthDiscoverResponse
		if resp, err = fetchOAuthMetadata(ctx, sessionOf(r).client, u); err == nil {
			writeJSON(w, http.StatusOK, resp)
			return
		}
	}
	writeError(w, http.StatusBadGateway, "Couldn't get the authorization server's metadata: "+err.Error()+".")
}

func fetchOAuthMetadata(ctx context.Context, client *http.Client, metadataURL string) (*oauthDiscoverResponse, error) {
	req, err := http.NewRequestWithContext(traffic.WithCall(ctx, &traffic.Call{}), http.MethodGet, metadataURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", metadataURL, resp.Status)
	}
	var doc struct {
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		ScopesSupported       []string `json:"scopes_supported"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthMetadataSize)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s isn't valid JSON", metadataURL)
	}
	if doc.TokenEndpoint == "" {
		return nil, fmt.Errorf("%s names no token endpoint", metadataURL)
	}
	return &oauthDiscoverResponse{
		MetadataURL: metadataURL, AuthorizationURL: doc.AuthorizationEndpoint, TokenURL: doc.TokenEndpoint, Scopes: nonNilStrings(doc.ScopesSupported),
	}, nil
}
