package schedule

import (
	"testing"
	"time"
)

func mustWindow(t *testing.T, name, sd, st, ed, et string) Window {
	t.Helper()
	w, err := NewWindow(name, sd, st, ed, et)
	if err != nil {
		t.Fatalf("NewWindow: %v", err)
	}
	return w
}

func ljubljana(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Ljubljana")
	if err != nil {
		t.Skipf("tz data unavailable: %v", err)
	}
	return loc
}

// The canonical window: Friday 16:00 -> Monday 06:00, Europe/Ljubljana.
func weekendSched(t *testing.T) *Schedule {
	s, err := Load("Europe/Ljubljana", []Window{mustWindow(t, "weekend", "fri", "16:00", "mon", "06:00")}, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return s
}

func TestWrapWindowActiveAcrossWeekend(t *testing.T) {
	loc := ljubljana(t)
	s := weekendSched(t)

	cases := []struct {
		name string
		when time.Time
		want bool
	}{
		{"fri 15:59 just before", time.Date(2026, 8, 14, 15, 59, 0, 0, loc), false},
		{"fri 16:00 start", time.Date(2026, 8, 14, 16, 0, 0, 0, loc), true},
		{"sat midday", time.Date(2026, 8, 15, 12, 0, 0, 0, loc), true},
		{"sun midnight", time.Date(2026, 8, 16, 0, 0, 0, 0, loc), true},
		{"mon 05:59 still frozen", time.Date(2026, 8, 17, 5, 59, 0, 0, loc), true},
		{"mon 06:00 lifted", time.Date(2026, 8, 17, 6, 0, 0, 0, loc), false},
		{"tue open", time.Date(2026, 8, 18, 10, 0, 0, 0, loc), false},
		{"thu open", time.Date(2026, 8, 13, 10, 0, 0, 0, loc), false},
	}
	for _, c := range cases {
		got := s.At(c.when).Active
		if got != c.want {
			t.Errorf("%s: active=%v want %v", c.name, got, c.want)
		}
	}
}

func TestUntilReportsWindowEnd(t *testing.T) {
	loc := ljubljana(t)
	s := weekendSched(t)
	// Saturday: the freeze should report it lifts Monday 06:00.
	st := s.At(time.Date(2026, 8, 15, 12, 0, 0, 0, loc))
	if !st.Active {
		t.Fatal("expected active on Saturday")
	}
	wantUntil := time.Date(2026, 8, 17, 6, 0, 0, 0, loc)
	if !st.Until.Equal(wantUntil) {
		t.Errorf("until=%s want %s", st.Until, wantUntil)
	}
}

// A window that does NOT wrap (single-day) behaves as a simple range.
func TestNonWrappingWindow(t *testing.T) {
	loc := ljubljana(t)
	s, err := Load("Europe/Ljubljana", []Window{mustWindow(t, "fri-afternoon", "fri", "12:00", "fri", "18:00")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.At(time.Date(2026, 8, 14, 11, 0, 0, 0, loc)).Active {
		t.Error("11:00 should be open")
	}
	if !s.At(time.Date(2026, 8, 14, 13, 0, 0, 0, loc)).Active {
		t.Error("13:00 should be frozen")
	}
	if s.At(time.Date(2026, 8, 14, 18, 0, 0, 0, loc)).Active {
		t.Error("18:00 should be open (exclusive end)")
	}
}

// DST correctness: on the spring-forward night, Europe/Ljubljana jumps from
// 02:00 to 03:00 (last Sunday of March). A window that ends Sunday 06:00 must
// still end at 06:00 local wall-clock, not shift by the DST hour. In 2026 the
// change is 29 March.
func TestDSTSpringForwardWindowEnd(t *testing.T) {
	loc := ljubljana(t)
	s, err := Load("Europe/Ljubljana", []Window{mustWindow(t, "weekend", "fri", "16:00", "mon", "06:00")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Sunday 2026-03-29 01:30 local (before the jump) is inside the weekend freeze.
	st := s.At(time.Date(2026, 3, 29, 1, 30, 0, 0, loc))
	if !st.Active {
		t.Fatal("expected frozen during DST-change Sunday")
	}
	// It should still report the lift at Monday 06:00 local wall-clock.
	wantUntil := time.Date(2026, 3, 30, 6, 0, 0, 0, loc)
	if !st.Until.Equal(wantUntil) {
		t.Errorf("DST until=%s want %s", st.Until, wantUntil)
	}
	// And Monday 06:00 local must be open even though a DST jump happened between.
	if s.At(time.Date(2026, 3, 30, 6, 0, 0, 0, loc)).Active {
		t.Error("Monday 06:00 after DST weekend should be open")
	}
}

// The same instant, evaluated from UTC input, must give the same answer:
// timezone conversion happens inside At.
func TestTimezoneConversionFromUTC(t *testing.T) {
	loc := ljubljana(t)
	s := weekendSched(t)
	// Friday 2026-08-14 16:30 Ljubljana == 14:30 UTC (CEST, +2).
	utc := time.Date(2026, 8, 14, 14, 30, 0, 0, time.UTC)
	if !s.At(utc).Active {
		t.Error("16:30 Ljubljana given as 14:30 UTC should be frozen")
	}
	local := time.Date(2026, 8, 14, 16, 30, 0, 0, loc)
	if s.At(utc).Active != s.At(local).Active {
		t.Error("UTC and local inputs for the same instant disagree")
	}
}

func TestBlackoutOverridesAndReports(t *testing.T) {
	loc := ljubljana(t)
	start := time.Date(2026, 12, 24, 0, 0, 0, 0, loc)
	end := time.Date(2026, 12, 27, 0, 0, 0, 0, loc)
	s, err := Load("Europe/Ljubljana", nil, []Blackout{{Name: "xmas", Start: start, End: end}})
	if err != nil {
		t.Fatal(err)
	}
	mid := time.Date(2026, 12, 25, 12, 0, 0, 0, loc) // a Friday, but blackout is what matters
	st := s.At(mid)
	if !st.Active || st.Reason != "blackout: xmas" {
		t.Errorf("expected xmas blackout active, got %+v", st)
	}
	if !st.Until.Equal(end) {
		t.Errorf("blackout until=%s want %s", st.Until, end)
	}
	if s.At(end).Active {
		t.Error("blackout end is exclusive; should be open at end")
	}
}

func TestNextEdges(t *testing.T) {
	loc := ljubljana(t)
	s := weekendSched(t)
	// Start Thursday; the next two edges should be Fri 16:00 ON, Mon 06:00 OFF.
	from := time.Date(2026, 8, 13, 9, 0, 0, 0, loc)
	edges := s.NextEdges(from, 2)
	if len(edges) != 2 {
		t.Fatalf("want 2 edges, got %d", len(edges))
	}
	if !edges[0].Into || edges[0].At.Weekday() != time.Friday || edges[0].At.Hour() != 16 {
		t.Errorf("first edge should be Fri 16:00 ON, got %+v", edges[0])
	}
	if edges[1].Into || edges[1].At.Weekday() != time.Monday || edges[1].At.Hour() != 6 {
		t.Errorf("second edge should be Mon 06:00 OFF, got %+v", edges[1])
	}
}

func TestZeroLengthWindowRejected(t *testing.T) {
	if _, err := NewWindow("bad", "fri", "16:00", "fri", "16:00"); err == nil {
		t.Error("zero-length window should be rejected")
	}
}

func untilOf(t *testing.T, at string, windows ...[4]string) string {
	t.Helper()
	var ws []Window
	for _, w := range windows {
		win, err := NewWindow("w", w[0], w[1], w[2], w[3])
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, win)
	}
	s, err := Load("Europe/Ljubljana", ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	now, err := time.ParseInLocation("2006-01-02 15:04", at, s.Location)
	if err != nil {
		t.Fatal(err)
	}
	st := s.At(now)
	if !st.Active {
		t.Fatalf("not active at %s", at)
	}
	return st.Until.Format("2006-01-02 15:04")
}

func TestUntilOnTheDayTheClocksChange(t *testing.T) {
	w := [4]string{"fri", "16:00", "sun", "06:00"}
	if got := untilOf(t, "2026-03-29 01:30", w); got != "2026-03-29 06:00" {
		t.Errorf("spring: %s", got)
	}
	if got := untilOf(t, "2026-10-25 05:30", w); got != "2026-10-25 06:00" {
		t.Errorf("autumn: %s", got)
	}
}

func TestUntilFollowsOverlappingWindows(t *testing.T) {
	got := untilOf(t, "2026-08-16 12:00",
		[4]string{"fri", "16:00", "mon", "06:00"}, [4]string{"mon", "05:00", "mon", "12:00"})
	if got != "2026-08-17 12:00" {
		t.Errorf("got %s, want the end of the second window", got)
	}
}

func TestTimesAreStrict(t *testing.T) {
	for _, s := range []string{"4:00pm", "24:00", "16"} {
		if _, err := NewWindow("w", "fri", s, "mon", "06:00"); err == nil {
			t.Errorf("%q must be rejected", s)
		}
	}
}
