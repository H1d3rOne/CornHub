// Package traffic provides client-side request/response interception, rule-based
// rewriting, and an in-memory (optionally disk-backed) traffic log for the
// management panel.
package traffic

import (
	"net/http"
	"regexp"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
)

// Phase identifies which side of a request a rule applies to.
const (
	PhaseRequest  = "request"
	PhaseResponse = "response"
)

// Rule describes a single match-and-rewrite operation applied to client-side
// traffic. An empty MatchPath or MatchMethod matches anything.
type Rule struct {
	Enabled       bool              `yaml:"enabled" json:"enabled"`
	Name          string            `yaml:"name" json:"name"`
	Phase         string            `yaml:"phase" json:"phase"`
	MatchPath     string            `yaml:"match-path" json:"match-path"`
	MatchMethod   string            `yaml:"match-method" json:"match-method"`
	BodyPattern   string            `yaml:"body-pattern" json:"body-pattern"`
	BodyReplace   string            `yaml:"body-replace" json:"body-replace"`
	SetHeaders    map[string]string `yaml:"set-headers" json:"set-headers"`
	RemoveHeaders []string          `yaml:"remove-headers" json:"remove-headers"`

	mu       sync.Mutex
	compiled bool
	pathRe   *regexp.Regexp
	bodyRe   *regexp.Regexp
	invalid  bool
}

// compile lazily builds the path and body regexps once. Rules with invalid
// regexps are marked invalid and skipped.
func (r *Rule) compile() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.compiled {
		return
	}
	r.compiled = true
	if r.MatchPath != "" {
		re, err := regexp.Compile(r.MatchPath)
		if err != nil {
			log.Errorf("traffic rule %q: invalid match-path regex: %v", r.Name, err)
			r.invalid = true
		} else {
			r.pathRe = re
		}
	}
	if r.BodyPattern != "" {
		re, err := regexp.Compile(r.BodyPattern)
		if err != nil {
			log.Errorf("traffic rule %q: invalid body-pattern regex: %v", r.Name, err)
			r.invalid = true
		} else {
			r.bodyRe = re
		}
	}
}

// matches reports whether the rule applies to the given phase, path and method.
func (r *Rule) matches(phase, path, method string) bool {
	if !r.Enabled || !strings.EqualFold(r.Phase, phase) {
		return false
	}
	r.compile()
	if r.invalid {
		return false
	}
	if r.pathRe != nil && !r.pathRe.MatchString(path) {
		return false
	}
	if r.MatchMethod != "" && !strings.EqualFold(r.MatchMethod, method) {
		return false
	}
	return true
}

// rewriteBody applies the body regex replacement. It returns the new body and
// whether any change occurred.
func (r *Rule) rewriteBody(body []byte) ([]byte, bool) {
	if r.bodyRe == nil || len(body) == 0 {
		return body, false
	}
	out := r.bodyRe.ReplaceAll(body, []byte(r.BodyReplace))
	if string(out) == string(body) {
		return body, false
	}
	return out, true
}

// applyHeaders mutates h according to SetHeaders/RemoveHeaders. It returns
// whether any change occurred.
func (r *Rule) applyHeaders(h http.Header) bool {
	changed := false
	for k, v := range r.SetHeaders {
		h.Set(k, v)
		changed = true
	}
	for _, k := range r.RemoveHeaders {
		if h.Get(k) != "" {
			h.Del(k)
			changed = true
		}
	}
	return changed
}
