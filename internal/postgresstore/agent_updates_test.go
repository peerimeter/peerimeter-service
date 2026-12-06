package postgresstore

import "testing"

func TestValidJobTransition(t *testing.T) {
	tests := []struct {
		current string
		next    string
		valid   bool
	}{
		{current: "queued", next: "downloading", valid: false},
		{current: "downloading", next: "downloading", valid: false},
		{current: "downloading", next: "verifying", valid: true},
		{current: "verifying", next: "installing", valid: true},
		{current: "installing", next: "restarting", valid: true},
		{current: "restarting", next: "succeeded", valid: true},
		{current: "failed", next: "failed", valid: false},
		{current: "succeeded", next: "failed", valid: false},
		{current: "expired", next: "expired", valid: false},
	}
	for _, test := range tests {
		t.Run(test.current+"-to-"+test.next, func(t *testing.T) {
			if got := validJobTransition(test.current, test.next); got != test.valid {
				t.Fatalf("validJobTransition(%q, %q) = %t, want %t", test.current, test.next, got, test.valid)
			}
		})
	}
}
