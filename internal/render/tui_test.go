package render

import (
	"strings"
	"testing"
	"time"

	"github.com/SuperMarioYL/leakmap/internal/leak"
	"github.com/SuperMarioYL/leakmap/internal/worktree"
	tea "github.com/charmbracelet/bubbletea"
)

func TestModelViewRendersNodesAndEdges(t *testing.T) {
	wts := []worktree.Worktree{{Path: "/repo/wt-a"}, {Path: "/repo/wt-b"}}
	ev := leak.Event{
		Timestamp:      time.Unix(0, 0).UTC(),
		SourceWorktree: "/repo/wt-a",
		TargetWorktree: "/repo/wt-b",
		SecretField:    "DB_TOKEN",
		MatchKind:      leak.MatchExact,
		Severity:       leak.SeveritySecret,
	}
	view := NewModel(wts, []leak.Event{ev}).View()
	for _, want := range []string{"wt-a", "wt-b", "leak edges", "DB_TOKEN", "exact", "secret"} {
		if !strings.Contains(view, want) {
			t.Errorf("view missing %q:\n%s", want, view)
		}
	}
	if got := NewModel(wts, nil).View(); !strings.Contains(got, "no cross-worktree leaks") {
		t.Errorf("empty view missing hint: %s", got)
	}
}

func TestModelUpdateHandlesSizeAndQuit(t *testing.T) {
	m := NewModel(nil, nil)
	updated, cmd := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	if cmd != nil {
		t.Fatal("window size should not return a command")
	}
	if got := updated.(Model); got.width != 80 || got.height != 24 {
		t.Fatalf("size not recorded: %dx%d", got.width, got.height)
	}

	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil {
		t.Fatal("q should request quit")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("q command should be tea.Quit")
	}

	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Fatal("ctrl+c should request quit")
	}
}

func TestShortPath(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", "?"},
		{"/repo", "/repo"},
		{"/a/b/wt-b", "b/wt-b"},
		{"/a/b/wt-b/", "b/wt-b"},
	}
	for _, c := range cases {
		if got := shortPath(c.in); got != c.want {
			t.Errorf("shortPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
