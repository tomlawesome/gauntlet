package gauntlet

import (
	"testing"
	"time"
)

// Session.PasswordProvenAt (#146): zero by default, so the first-factor
// enrolment window fails closed. The store never invents it; sessions
// made through Create and CreateFrom carry none, and the two ways a
// session continues another copy the value unchanged.

func TestSessionCreateLeavesPasswordProvenAtZero(t *testing.T) {
	s := NewSessionStore(time.Hour, 24*time.Hour)
	now := time.Now()
	if got := s.Create("user-1", now).PasswordProvenAt; !got.IsZero() {
		t.Errorf("Create set PasswordProvenAt = %v, want zero", got)
	}
	if got := s.CreateFrom("user-1", SessionClient{Address: "203.0.113.5"}, now).PasswordProvenAt; !got.IsZero() {
		t.Errorf("CreateFrom set PasswordProvenAt = %v, want zero", got)
	}
}

func TestSessionCreateContinuingCopiesPasswordProvenAt(t *testing.T) {
	s := NewSessionStore(time.Hour, 24*time.Hour)
	t0 := time.Now()
	proven := t0.Add(-2 * time.Minute)
	from := Session{ID: "old", UserID: "user-1", IssuedAt: t0, ExpiresAt: t0.Add(time.Hour), LastUsedAt: t0, PasswordProvenAt: proven}

	next := s.CreateContinuing(from, SessionClient{}, t0.Add(10*time.Minute))
	if !next.PasswordProvenAt.Equal(proven) {
		t.Errorf("CreateContinuing PasswordProvenAt = %v, want the old %v", next.PasswordProvenAt, proven)
	}
	stored, ok := s.Peek(next.ID, t0.Add(10*time.Minute))
	if !ok || !stored.PasswordProvenAt.Equal(proven) {
		t.Errorf("the stored continued session holds PasswordProvenAt = %v (live %v), want %v", stored.PasswordProvenAt, ok, proven)
	}

	zero := s.CreateContinuing(Session{ID: "old2", UserID: "user-1", IssuedAt: t0}, SessionClient{}, t0)
	if !zero.PasswordProvenAt.IsZero() {
		t.Errorf("CreateContinuing from a zero stamp gave %v, want zero", zero.PasswordProvenAt)
	}
}

func TestSessionResumeCopiesPasswordProvenAt(t *testing.T) {
	s := NewSessionStore(time.Hour, 24*time.Hour)
	t0 := time.Now()
	sess := s.Create("user-1", t0)
	proven := t0.Add(-time.Minute)
	s.mu.Lock()
	stamped := s.sessions[sess.ID]
	stamped.PasswordProvenAt = proven
	s.sessions[sess.ID] = stamped
	s.mu.Unlock()

	idle := t0.Add(2 * time.Hour)
	resumed, ok := s.Resume(sess.ID, SessionClient{}, idle)
	if !ok {
		t.Fatal("a timed-out session inside the ceiling did not resume")
	}
	if !resumed.PasswordProvenAt.Equal(proven) {
		t.Errorf("Resume PasswordProvenAt = %v, want the old %v", resumed.PasswordProvenAt, proven)
	}
}

func TestSessionValidateAndPeekKeepPasswordProvenAt(t *testing.T) {
	s := NewSessionStore(time.Hour, 24*time.Hour)
	t0 := time.Now()
	sess := s.Create("user-1", t0)
	proven := t0.Add(-time.Minute)
	s.mu.Lock()
	stamped := s.sessions[sess.ID]
	stamped.PasswordProvenAt = proven
	s.sessions[sess.ID] = stamped
	s.mu.Unlock()

	if got, ok := s.Validate(sess.ID, t0.Add(30*time.Minute)); !ok || !got.PasswordProvenAt.Equal(proven) {
		t.Errorf("Validate = %v (live %v), want PasswordProvenAt %v through the sliding renewal", got.PasswordProvenAt, ok, proven)
	}
	if got, ok := s.Peek(sess.ID, t0.Add(31*time.Minute)); !ok || !got.PasswordProvenAt.Equal(proven) {
		t.Errorf("Peek = %v (live %v), want PasswordProvenAt %v", got.PasswordProvenAt, ok, proven)
	}
}
