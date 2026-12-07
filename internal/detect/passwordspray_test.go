package detect

import (
	"testing"
	"time"

	"github.com/NexusFang-tech/entrawatch/internal/model"
)

func TestPasswordSpray_FiresAndMarksLanded(t *testing.T) {
	reset()
	var s []model.SignIn
	for i, u := range []string{"a", "b", "c", "d", "e"} {
		s = append(s, fail(u+"@x", "9.9.9.9", "EXO", 50126, t0.Add(time.Duration(i)*time.Minute)))
	}
	s = append(s, ok("c@x", "9.9.9.9", "EXO", t0.Add(10*time.Minute))) // landed on c
	f := PasswordSpray{}.Run(s)
	if len(f) != 1 || f[0].Severity != High || f[0].ATTACK != "T1110.003" {
		t.Fatalf("want 1 High T1110.003 (landed), got %+v", f)
	}
}

func TestPasswordSpray_IgnoresNATGateway(t *testing.T) {
	reset()
	var s []model.SignIn
	for _, u := range []string{"a", "b", "c", "d", "e", "f"} { // 6 succeed
		s = append(s, ok(u+"@x", "10.0.0.1", "EXO", t0))
	}
	for i, u := range []string{"a", "b", "c", "d", "e"} { // 5 occasional typos
		s = append(s, fail(u+"@x", "10.0.0.1", "EXO", 50126, t0.Add(time.Duration(i)*time.Minute)))
	}
	if f := (PasswordSpray{}).Run(s); len(f) != 0 {
		t.Fatalf("shared gateway (more successes than failures) should not flag, got %d", len(f))
	}
}

func TestPasswordSpray_BelowThreshold(t *testing.T) {
	reset()
	var s []model.SignIn
	for i, u := range []string{"a", "b", "c"} { // only 3 distinct users
		s = append(s, fail(u+"@x", "9.9.9.9", "EXO", 50126, t0.Add(time.Duration(i)*time.Minute)))
	}
	if f := (PasswordSpray{}).Run(s); len(f) != 0 {
		t.Fatalf("below %d-user threshold should not fire, got %d", sprayMinUsers, len(f))
	}
}
