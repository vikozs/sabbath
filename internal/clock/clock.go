// Package clock computes the desired param state the reconcile loop should
// write. It is override-aware: a break-glass lift (override=off with a future
// overrideUntil) must survive the loop, otherwise the next tick would re-freeze
// during an incident. Pure and unit-tested; the loop just does I/O around it.
package clock

import (
	"time"

	"github.com/vikozs/sabbath/internal/schedule"
)

// Desired returns the param data map the loop should write, given the schedule,
// the current instant, and the current param data (as read from the cluster).
//
// The schedule's timezone is written along, so that `sabbath lift --until HH:MM`
// can read a time the way this installation does.
func Desired(sch *schedule.Schedule, now time.Time, current map[string]string) map[string]string {
	// Honour an active break-glass override.
	if current["override"] == "off" {
		if until, err := time.Parse(time.RFC3339, current["overrideUntil"]); err == nil && now.Before(until) {
			// Keep the freeze lifted; preserve the override fields verbatim.
			return map[string]string{
				"active":        "false",
				"reason":        orDefault(current["reason"], "break-glass"),
				"until":         current["until"],
				"override":      "off",
				"overrideUntil": current["overrideUntil"],
				"timezone":      sch.Location.String(),
			}
		}
		// Override expired: fall through to schedule and clear it.
	}

	st := sch.At(now)
	data := map[string]string{
		"active":        boolStr(st.Active),
		"override":      "",
		"overrideUntil": "",
		"timezone":      sch.Location.String(),
	}
	if st.Active {
		data["reason"] = st.Reason
		data["until"] = st.Until.In(sch.Location).Format("2006-01-02 15:04 MST")
	} else {
		data["reason"] = "open"
		data["until"] = ""
	}
	return data
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
