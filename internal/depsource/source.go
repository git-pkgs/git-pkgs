// Package depsource preserves explicit dependency source declarations in the index.
package depsource

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/git-pkgs/manifests"
)

// Source is a declaration from a manifest, not a resolved package identity.
type Source struct {
	Kind   manifests.SourceKind `json:"kind"`
	Target string               `json:"value"`
	Branch string               `json:"branch,omitempty"`
	Tag    string               `json:"tag,omitempty"`
	Ref    string               `json:"ref,omitempty"`
	Rel    string               `json:"rel,omitempty"`
}

func From(s manifests.Source) Source {
	return Source{Kind: s.Kind, Target: s.Value, Branch: s.Branch, Tag: s.Tag, Ref: s.Ref, Rel: s.Rel}
}

// Value stores an absent declaration as SQL NULL.
func (s Source) Value() (driver.Value, error) {
	if s == (Source{}) {
		return nil, nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

func (s *Source) Scan(v any) error {
	*s = Source{}
	switch v := v.(type) {
	case nil:
		return nil
	case string:
		return json.Unmarshal([]byte(v), s)
	default:
		return fmt.Errorf("reading dependency source: expected SQLite TEXT, got %T", v)
	}
}

func (s Source) String() string {
	if s == (Source{}) {
		return "(unspecified)"
	}
	fields := []string{string(s.Kind), s.Target}
	for _, f := range []struct{ key, value string }{{"branch", s.Branch}, {"tag", s.Tag}, {"ref", s.Ref}, {"rel", s.Rel}} {
		if f.value != "" {
			fields = append(fields, f.key+"="+f.value)
		}
	}
	return strings.Join(fields, " ")
}
