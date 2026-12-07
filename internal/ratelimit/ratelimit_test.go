package ratelimit

import "testing"

func TestIPLimiter(t *testing.T) {
	lim := NewIPLimiter(60, 3)

	for i := 0; i < 3; i++ {
		if !lim.Allow("10.0.0.1") {
			t.Fatalf("expected burst request %d to be allowed", i+1)
		}
	}
	if lim.Allow("10.0.0.1") {
		t.Fatal("expected 4th immediate request to be rate-limited")
	}
	if !lim.Allow("10.0.0.2") {
		t.Fatal("expected independent IP to be allowed")
	}
}
