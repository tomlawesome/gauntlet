package gauntlet

import "time"

// HeldSignIn is the latest sign-in on an account that gate's
// unusual-sign-in policy held (#107): every credential right, no session
// issued.
type HeldSignIn struct {
	At        time.Time     `json:"at"`
	Outcome   SignInOutcome `json:"outcome"` // refused | confirm_sent | escape_issued
	UserAgent string        `json:"userAgent,omitempty"`
	Country   string        `json:"country,omitempty"`
}

// HoldSignIn records held as accountID's latest held sign-in (#107),
// replacing any earlier one. UserAgent and Country are cleaned as
// SessionClient.Clean does. Refused with ErrUserNotFound for an account
// that does not exist.
//
// A hold is written after the held attempt's own event, so a completed
// sign-in (RememberSignIn, which clears the hold) can land between the
// two. When the account has completed a sign-in at or after held.At the
// write is skipped and nil is returned: the hold is already answered,
// and nothing failed. The time of the latest completed sign-in is the
// newest User.KnownBrowsers IssuedAt, which only RememberSignIn sets (a
// password check, and so LastLogin, is part of the held attempt itself).
func (s *Store) HoldSignIn(accountID string, held HeldSignIn) error {
	c := SessionClient{UserAgent: held.UserAgent, Country: held.Country}.Clean()
	held.UserAgent, held.Country = c.UserAgent, c.Country
	s.reloadIfStale()
	return s.mutate(func(st *storeState) error {
		u, ok := st.byID[accountID]
		if !ok {
			return ErrUserNotFound
		}
		for _, b := range u.KnownBrowsers {
			if !b.IssuedAt.Before(held.At) {
				return nil
			}
		}
		u.HeldSignIn = &held
		return nil
	})
}
