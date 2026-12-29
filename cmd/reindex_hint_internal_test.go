package cmd

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/indexer"
)

func TestReindexHintIsOnlyForUnreadableCommits(t *testing.T) {
	other := errors.New("disk full")
	if got := withReindexHint(other); got != other {
		t.Errorf("another error became %q", got)
	}
	unreadable := fmt.Errorf("main: %w", &indexer.UnreadableCommitError{SHA: "abc", Err: other})
	got := withReindexHint(unreadable)
	if !strings.Contains(got.Error(), "git pkgs reindex") || !errors.Is(got, other) {
		t.Errorf("error %q lacks the hint or its cause", got)
	}
}
