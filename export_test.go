package gauntlet

// registerKDFForTest adds a password KDF to the table for one test and
// returns the function that takes it out again (#167). Tests only: the
// table has no registration function in the package itself. Not safe to
// use from a parallel test.
func registerKDFForTest(name string, verify func(password, encoded string) bool, needsUpgrade func(encoded string) bool) (restore func()) {
	prev, had := passwordKDFs[name]
	passwordKDFs[name] = passwordKDF{verify: verify, needsUpgrade: needsUpgrade}
	return func() {
		if had {
			passwordKDFs[name] = prev
			return
		}
		delete(passwordKDFs, name)
	}
}
