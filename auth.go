package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

type Token struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    time.Time
}

type Auth struct {
	mu sync.RWMutex

	grantType    string
	username     string
	password     string
	scope        string
	clientID     string
	clientSecret string

	token *Token

	http *http.Client

	refreshTimer *time.Timer
	tryAgain     time.Time
}

type Response struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

func (s *Auth) Get() (*Response, error) {
	token := &Response{}

	s.mu.RLock()
	if s.token != nil && time.Until(s.token.ExpiresAt) > time.Minute {
		token.AccessToken = s.token.AccessToken
		token.ExpiresIn = int(time.Until(s.token.ExpiresAt).Seconds())
		s.mu.RUnlock()
		return token, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()

	if time.Now().Before(s.tryAgain) {
		return nil, errors.New("cooling down, try again in a second")
	}

	if s.token != nil && s.token.RefreshToken != "" {
		if err := s.refresh(); err == nil {
			token.AccessToken = s.token.AccessToken
			token.ExpiresIn = int(time.Until(s.token.ExpiresAt).Seconds())
			return token, nil
		}
	}

	if err := s.login(); err != nil {
		return nil, err
	}

	token.AccessToken = s.token.AccessToken
	token.ExpiresIn = int(time.Until(s.token.ExpiresAt).Seconds())

	return token, nil
}

func (s *Auth) login() error {
	form := map[string]string{
		"grant_type":    s.grantType,
		"scope":         s.scope,
		"username":      s.username,
		"password":      s.password,
		"client_id":     s.clientID,
		"client_secret": s.clientSecret,
	}

	return s.auth(form)
}

func (s *Auth) refresh() error {
	form := map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": s.token.RefreshToken,
		"client_id":     s.clientID,
		"client_secret": s.clientSecret,
	}

	return s.auth(form)
}

func (s *Auth) auth(body map[string]string) error {
	b, _ := json.Marshal(body)

	req, err := http.NewRequest(
		"POST",
		"https://osu.ppy.sh/oauth/token",
		bytes.NewReader(b),
	)

	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 {
		return errors.New("unauthorized")
	}

	if resp.StatusCode >= 500 {
		s.tryAgain = time.Now().Add(1 * time.Minute)
		return fmt.Errorf("server error: %d", resp.StatusCode)
	}

	if resp.StatusCode == 429 {
		s.tryAgain = time.Now().Add(1 * time.Hour)
		return errors.New("ratelimted")
	}

	if resp.StatusCode != 200 {
		return fmt.Errorf("auth failed: %d", resp.StatusCode)
	}

	var r struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return err
	}

	expires := time.Duration(r.ExpiresIn) * time.Second
	expiresAt := time.Now().Add(expires)

	s.token = &Token{
		AccessToken:  r.AccessToken,
		RefreshToken: r.RefreshToken,
		ExpiresAt:    expiresAt,
	}

	s.scheduleRefresh(expires)

	return nil
}

func (s *Auth) scheduleRefresh(expires time.Duration) {
	if s.refreshTimer != nil {
		s.refreshTimer.Stop()
	}

	t := expires - (time.Second * 15)
	if t < time.Second {
		t = time.Second
	}

	s.refreshTimer = time.AfterFunc(t, func() {
		s.mu.Lock()
		defer s.mu.Unlock()

		_ = s.refresh()
	})
}
