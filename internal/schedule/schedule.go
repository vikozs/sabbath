// Package schedule computes whether a freeze is active at a given instant,
// from a set of recurring weekly windows plus optional one-off blackout ranges,
// evaluated in a configured IANA timezone so DST is handled by the standard
// library rather than by hand.
//
// A recurring window is expressed as (start weekday+time) -> (end weekday+time).
// Windows may wrap across the week boundary (for example Fri 16:00 -> Mon 06:00).
// Everything here is pure: no clock reads except the "now" the caller passes in,
// which makes the whole thing trivially testable across DST edges.
package schedule

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Weekday wraps time.Weekday with parsing from short names.
var weekdayNames = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday,
	"wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

func parseWeekday(s string) (time.Weekday, error) {
	if w, ok := weekdayNames[strings.ToLower(strings.TrimSpace(s))]; ok {
		return w, nil
	}
	return 0, fmt.Errorf("invalid weekday %q (use sun..sat)", s)
}

// clock is a weekday + minute-of-day, the two coordinates of a weekly instant.
type clock struct {
	day time.Weekday
	min int // minutes since 00:00, 0..1439
}

// weekMinute maps a weekly clock to a single ordinal 0..10079 (7*1440),
// with the week starting on Sunday 00:00, so windows become simple ranges.
func (c clock) weekMinute() int { return int(c.day)*1440 + c.min }

func parseHHMM(s string) (int, error) {
	s = strings.TrimSpace(s)
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("invalid time %q (use HH:MM, 24-hour)", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

// Window is a recurring weekly freeze period.
type Window struct {
	Name  string
	Start clock
	End   clock
}

// NewWindow builds a Window from string coordinates, e.g.
// NewWindow("weekend", "fri", "16:00", "mon", "06:00").
func NewWindow(name, startDay, startTime, endDay, endTime string) (Window, error) {
	sd, err := parseWeekday(startDay)
	if err != nil {
		return Window{}, err
	}
	sm, err := parseHHMM(startTime)
	if err != nil {
		return Window{}, err
	}
	ed, err := parseWeekday(endDay)
	if err != nil {
		return Window{}, err
	}
	em, err := parseHHMM(endTime)
	if err != nil {
		return Window{}, err
	}
	if sd == ed && sm == em {
		return Window{}, fmt.Errorf("window %q has zero length", name)
	}
	return Window{Name: name, Start: clock{sd, sm}, End: clock{ed, em}}, nil
}

// contains reports whether the weekly instant wm (0..10079) falls inside the
// window, honouring wrap-around across the Sun/Sun boundary.
func (w Window) contains(wm int) bool {
	s, e := w.Start.weekMinute(), w.End.weekMinute()
	if s < e {
		return wm >= s && wm < e
	}
	// wraps past the end of the week: active if after start OR before end.
	return wm >= s || wm < e
}

// Blackout is a one-off absolute time range (inclusive start, exclusive end),
// used for release embargoes and holiday freezes that do not recur weekly.
type Blackout struct {
	Name  string
	Start time.Time
	End   time.Time
}

func (b Blackout) contains(t time.Time) bool {
	return !t.Before(b.Start) && t.Before(b.End)
}

// Schedule is the full set of recurring windows and one-off blackouts, plus the
// timezone they are evaluated in.
type Schedule struct {
	Location  *time.Location
	Windows   []Window
	Blackouts []Blackout
}

// Load builds a Schedule, resolving the IANA timezone name.
func Load(tz string, windows []Window, blackouts []Blackout) (*Schedule, error) {
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("unknown timezone %q: %w", tz, err)
	}
	return &Schedule{Location: loc, Windows: windows, Blackouts: blackouts}, nil
}

// State is the answer to "is the freeze on right now".
type State struct {
	Active bool
	Reason string    // which window/blackout, human readable
	Until  time.Time // when the current active period ends (zero if not active)
}

// At reports the freeze state at instant t. t is converted into the schedule's
// timezone first, so DST is applied by the standard library. Until is the moment
// the freeze really ends: when another window or blackout is active at the end of
// the first one, it is followed to its own end.
func (s *Schedule) At(t time.Time) State {
	st := s.at(t)
	// Bounded, because windows can cover the whole week and never end.
	for i := 0; st.Active && i < 2*(len(s.Windows)+len(s.Blackouts)); i++ {
		next := s.at(st.Until)
		if !next.Active {
			break
		}
		st.Until = next.Until
	}
	return st
}

// at is At without following overlapping periods.
func (s *Schedule) at(t time.Time) State {
	lt := t.In(s.Location)

	// One-off blackouts win and report their own end.
	for _, b := range s.Blackouts {
		if b.contains(lt) {
			return State{Active: true, Reason: "blackout: " + b.Name, Until: b.End.In(s.Location)}
		}
	}

	wm := clock{lt.Weekday(), lt.Hour()*60 + lt.Minute()}.weekMinute()
	for _, w := range s.Windows {
		if w.contains(wm) {
			return State{Active: true, Reason: "window: " + w.Name, Until: s.windowEndAfter(lt, w)}
		}
	}
	return State{Active: false}
}

// windowEndAfter returns the next wall-clock instant at which window w ends,
// after lt.
func (s *Schedule) windowEndAfter(lt time.Time, w Window) time.Time {
	// time.Date with calendar fields, not a duration added to midnight: on the day
	// the clocks change those two differ by an hour.
	endIn := func(week int) time.Time {
		return time.Date(lt.Year(), lt.Month(),
			lt.Day()-int(lt.Weekday())+int(w.End.day)+7*week,
			w.End.min/60, w.End.min%60, 0, 0, s.Location)
	}
	end := endIn(0)
	// If the end we computed is not after lt, it is next week's occurrence.
	if !end.After(lt) {
		end = endIn(1)
	}
	return end
}

// Edge is an upcoming transition: when the freeze turns on or off.
type Edge struct {
	At   time.Time
	Into bool // true = freeze turns ON at this instant, false = turns OFF
	What string
}

// NextEdges returns up to n upcoming freeze transitions after t, by sampling
// forward. Sampling at one-minute resolution over a bounded horizon is more
// than accurate enough for schedules whose finest granularity is a minute, and
// it is DST-safe because each sample is evaluated through At.
func (s *Schedule) NextEdges(t time.Time, n int) []Edge {
	var edges []Edge
	prev := s.At(t)
	step := time.Minute
	horizon := t.Add(60 * 24 * time.Hour) // 60 days is plenty for weekly windows
	for cur := t.Add(step); cur.Before(horizon) && len(edges) < n; cur = cur.Add(step) {
		st := s.At(cur)
		if st.Active != prev.Active {
			what := prev.Reason
			if st.Active {
				what = st.Reason
			}
			edges = append(edges, Edge{At: cur.In(s.Location), Into: st.Active, What: what})
		}
		prev = st
	}
	return edges
}

// Describe renders the schedule as human-readable lines, sorted for stable output.
func (s *Schedule) Describe() []string {
	var out []string
	ws := append([]Window(nil), s.Windows...)
	sort.Slice(ws, func(i, j int) bool {
		return ws[i].Start.weekMinute() < ws[j].Start.weekMinute()
	})
	for _, w := range ws {
		out = append(out, fmt.Sprintf("%-16s %s %02d:%02d -> %s %02d:%02d",
			w.Name,
			shortDay(w.Start.day), w.Start.min/60, w.Start.min%60,
			shortDay(w.End.day), w.End.min/60, w.End.min%60))
	}
	for _, b := range s.Blackouts {
		out = append(out, fmt.Sprintf("%-16s %s -> %s (one-off)",
			b.Name, b.Start.In(s.Location).Format("2006-01-02 15:04"),
			b.End.In(s.Location).Format("2006-01-02 15:04")))
	}
	return out
}

func shortDay(d time.Weekday) string {
	return []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}[d]
}
