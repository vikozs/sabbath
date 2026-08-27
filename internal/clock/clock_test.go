package clock

import (
	"testing"
	"time"

	"github.com/vikozs/sabbath/internal/schedule"
)

func sched(t *testing.T) *schedule.Schedule {
	t.Helper()
	w, err := schedule.NewWindow("weekend", "fri", "16:00", "mon", "06:00")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schedule.Load("Europe/Ljubljana", []schedule.Window{w}, nil)
	if err != nil {
		t.Skipf("tz unavailable: %v", err)
	}
	return s
}

func TestScheduleGovernsWhenNoOverride(t *testing.T) {
	s := sched(t)
	loc := s.Location
	// Saturday: schedule says frozen.
	got := Desired(s, time.Date(2026, 8, 15, 12, 0, 0, 0, loc), map[string]string{})
	if got["active"] != "true" {
		t.Errorf("expected active=true on Saturday, got %q", got["active"])
	}
	// Tuesday: open.
	got = Desired(s, time.Date(2026, 8, 18, 12, 0, 0, 0, loc), map[string]string{})
	if got["active"] != "false" {
		t.Errorf("expected active=false on Tuesday, got %q", got["active"])
	}
}

func TestBreakGlassOverrideSurvivesDuringFreeze(t *testing.T) {
	s := sched(t)
	loc := s.Location
	// It is Saturday (schedule = frozen), but a lift is in effect until later.
	now := time.Date(2026, 8, 15, 12, 0, 0, 0, loc)
	until := now.Add(2 * time.Hour).UTC().Format(time.RFC3339)
	current := map[string]string{"override": "off", "overrideUntil": until, "reason": "break-glass: INC-1"}
	got := Desired(s, now, current)
	if got["active"] != "false" {
		t.Errorf("break-glass must keep active=false even though schedule says frozen; got %q", got["active"])
	}
	if got["override"] != "off" {
		t.Error("override must be preserved while still valid")
	}
}

func TestExpiredOverrideFallsBackToSchedule(t *testing.T) {
	s := sched(t)
	loc := s.Location
	now := time.Date(2026, 8, 15, 12, 0, 0, 0, loc) // Saturday, frozen by schedule
	past := now.Add(-1 * time.Hour).UTC().Format(time.RFC3339)
	current := map[string]string{"override": "off", "overrideUntil": past, "reason": "break-glass: INC-1"}
	got := Desired(s, now, current)
	if got["active"] != "true" {
		t.Errorf("expired override must fall back to schedule (frozen), got %q", got["active"])
	}
	if got["override"] != "" {
		t.Error("expired override must be cleared")
	}
}
