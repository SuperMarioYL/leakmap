package proc

import "testing"

func TestIsUnder(t *testing.T) {
	cases := []struct {
		path, base string
		want       bool
	}{
		{"/repo/wt-b", "/repo/wt-b", true},
		{"/repo/wt-b/src/db.go", "/repo/wt-b", true},
		{"/repo/wt-bc", "/repo/wt-b", false},
		{"/repo/wt-a", "/repo/wt-b", false},
	}
	for _, c := range cases {
		if got := isUnder(c.path, c.base); got != c.want {
			t.Errorf("isUnder(%q, %q) = %v, want %v", c.path, c.base, got, c.want)
		}
	}
}

func TestMapWorktreesEmpty(t *testing.T) {
	if got := MapWorktrees(nil); len(got) != 0 {
		t.Fatalf("want no mappings for no worktrees, got %+v", got)
	}
}
