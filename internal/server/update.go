package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The web UI shows the running version and, when GitHub has a newer release, a link to it.
// TOKD_UPDATE_CHECK=off turns the check off; nothing else is sent than the request itself.
const (
	releaseAPI    = "https://api.github.com/repos/paidem/tokd/releases/latest"
	updateEvery   = 12 * time.Hour
	updateTimeout = 15 * time.Second
)

// release is a newer version than the one running.
type release struct {
	Tag string // e.g. v0.4.0
	URL string // its release page with the notes
}

// updateCheck asks GitHub for the latest release now and then every updateEvery, until ctx ends.
func (s *Server) updateCheck(ctx context.Context) {
	for {
		if rel, err := latestRelease(ctx, releaseAPI); err != nil {
			log.Printf("update check: %v", err)
		} else {
			s.setLatest(rel)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(updateEvery):
		}
	}
}

func latestRelease(ctx context.Context, api string) (release, error) {
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", api, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "tokd/"+Version)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		return release{}, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return release{}, fmt.Errorf("%s: %s", api, r.Status)
	}
	var body struct {
		Tag string `json:"tag_name"`
		URL string `json:"html_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return release{}, err
	}
	return release{Tag: body.Tag, URL: body.URL}, nil
}

// setLatest records rel if it is newer than the running version.
func (s *Server) setLatest(rel release) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !newerVersion(rel.Tag, Version) {
		s.latest = nil
		return
	}
	if s.latest == nil || s.latest.Tag != rel.Tag {
		log.Printf("tokd %s is available (running %s): %s", rel.Tag, Version, rel.URL)
	}
	s.latest = &rel
}

// update returns the newer release, or nil when there is none or the check is off.
func (s *Server) update() *release {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.latest
}

// newerVersion reports whether tag is a later vX.Y.Z than cur. A dev build or anything
// that is not a plain version never counts as outdated.
func newerVersion(tag, cur string) bool {
	a, okA := parseVersion(tag)
	b, okB := parseVersion(cur)
	if !okA || !okB {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
