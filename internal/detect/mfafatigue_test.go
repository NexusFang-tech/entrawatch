package detect

import (
	"testing"
	"time"

	"github.com/NexusFang-tech/entrawatch/internal/model"
)

func TestMFAFatigue_HighWhenUserCaves(t *testing.T) {
	reset()
	var s []model.SignIn
	for i := 0; i < 5; i++ { // 5 denied pushes at 0,2,4,6,8 min
		s = append(s, fail("v@x", "8.8.8.8", "Admin", 500121, t0.Add(time.Duration(i*2)*time.Minute)))
	}
	s = append(s, ok("v@x", "8.8.8.8", "Admin", t0.Add(9*time.Minute))) // approved under pressure
	f := MFAFatigue{}.Run(s)
	if len(f) != 1 || f[0].Severity != High || f[0].ATTACK != "T1621" {
		t.Fatalf("want 1 High T1621 (caved), got %+v", f)
	}
}

func TestMFAFatigue_MediumWhenAllDenied(t *testing.T) {
	reset()
	var s []model.SignIn
	for i := 0; i < 5; i++ {
		s = append(s, fail("v@x", "8.8.8.8", "Admin", 500121, t0.Add(time.Duration(i*2)*time.Minute)))
	}
	f := MFAFatigue{}.Run(s)
	if len(f) != 1 || f[0].Severity != Medium {
		t.Fatalf("want 1 Medium (no success), got %+v", f)
	}
}

func TestMFAFatigue_BelowThreshold(t *testing.T) {
	reset()
	var s []model.SignIn
	for i := 0; i < 3; i++ { // only 3 prompts
		s = append(s, fail("v@x", "8.8.8.8", "Admin", 500121, t0.Add(time.Duration(i)*time.Minute)))
	}
	if f := (MFAFatigue{}).Run(s); len(f) != 0 {
		t.Fatalf("below %d-prompt threshold should not fire, got %d", fatigueMinPrompts, len(f))
	}
}
