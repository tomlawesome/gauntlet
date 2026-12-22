package persist

import (
	"context"
	"errors"
	"fmt"
)

// StartupError is returned by Open when a store's document exists but
// could not be loaded or parsed. Copied from mikroview's
// internal/persist/open.go (issue #378 there), which fixed exactly this
// bug: a caller that built a store around a backend which failed to load
// still held a live, writable backend, and the next persist call
// overwrote the operator's on-disk document with whatever the near-empty
// in-memory store held. StartupError, and the contract Open enforces
// around it, mean no store is ever constructed on that path.
type StartupError struct {
	// Store names the persisted store in operator-facing terms, e.g.
	// "the accounts store" -- whatever the caller passed to Open.
	Store string
	// Location is where the document lives -- backend.Describe(), e.g.
	// "memory store" or "postgres store 'accounts'". Always
	// credential-free, so safe straight into a log line.
	Location string
	// Err is the underlying failure: the backend's Load error, or the
	// caller's decode (typically json.Unmarshal) error against a
	// document that did load.
	Err error
}

// backendRefusal is a cause that refuses the backend itself before
// anything is read -- one that would store the document in the clear,
// say (#168). Nothing was loaded, so a StartupError with such a cause
// gives the cause's own message, not the advice to restore a backup.
type backendRefusal interface{ RefusesBackend() bool }

func (e *StartupError) Error() string {
	var r backendRefusal
	if errors.As(e.Err, &r) && r.RefusesBackend() {
		return fmt.Sprintf("%v (%s)", e.Err, e.Location)
	}
	if way := wayBack(e.Err); way != "" {
		return fmt.Sprintf("%s (%s) could not be opened: %v -- refusing to start. %s",
			e.Store, e.Location, e.Err, way)
	}
	return fmt.Sprintf(
		"%s (%s) exists but could not be loaded: %v -- refusing to start with %s in an unknown state. "+
			"This is NOT a fresh install: restore it from a backup, or deliberately move it aside and "+
			"restart to accept starting %s fresh (container/host access is required either way)",
		e.Store, e.Location, e.Err, e.Store, e.Store,
	)
}

func (e *StartupError) Unwrap() error { return e.Err }

// wayBack is the way back for a cause that restoring a backup or
// starting fresh would not fix (#174), or "" for any other cause, which
// keeps the general advice.
//
// Anyone who can write the storage can cause each of these without a
// key (ADR-0022), so a step that accepts the document always carries
// the condition that makes it safe (#180).
func wayBack(err error) string {
	switch {
	case errors.Is(err, ErrUnknownKey):
		// A damaged key id reads as an unknown key too (#181).
		return "If you put this copy here yourself, or still use the key it names, add that key " +
			"to the keyring as a read-only key, then start again. If you dropped that key to cut " +
			"off older copies and did not put this copy here, someone has put an older one back: " +
			"restore a sealed backup made since, and check who can write the storage. If it names " +
			"none of your keys, the document is damaged: restore a sealed backup."
	case errors.Is(err, ErrSealTooOld):
		return "Restore the newer copy unless you know why this one is older. Take the floor off " +
			"only if you put this copy here yourself, or this install never ran a release that " +
			"calls Reseal: then start once without the floor, call Reseal, and set the floor " +
			"again. Otherwise someone else has put an older copy back, and accepting it makes " +
			"its accounts, passwords and tokens current: do not, and check who can write the storage."
	case errors.Is(err, errNotSealed):
		// A sealed document whose first bytes are damaged reads as not
		// sealed too, so that case comes first.
		return "The document is not a sealed one, and this build never reads an unencrypted " +
			"document. If this store has ever been sealed, the document is damaged or has been " +
			"replaced: restore a sealed backup, and check who can write the storage. Only if this " +
			"store has never been sealed, and the document is the one your earlier release wrote: " +
			"open it once with an earlier release that has MigratePlaintext set, which seals it " +
			"and accepts every account and token in it."
	}
	return ""
}

// Open loads one store's document under gauntlet's fail-closed startup
// policy, copied from mikroview's internal/persist.Open (#378):
//
//   - A document that has never been written is a normal first boot:
//     Open returns a nil error, existed==false, and never calls decode.
//     The caller builds an empty store with the backend attached, same
//     as always.
//   - A document that exists but cannot be read (Load fails) or cannot
//     be parsed (decode fails) is not a degraded-but-safe state -- it is
//     refused outright, as a *StartupError. The caller MUST NOT
//     construct a store around b in that case. Doing so anyway is
//     exactly the bug #378 fixed: a store built around a backend that
//     failed to load still has a live, writable backend, and the next
//     persist call overwrites the operator's on-disk document with
//     whatever the near-empty in-memory store held.
//
// name identifies the store in the returned error, e.g. "the accounts
// store". decode is called with the document's bytes exactly when one
// exists -- ordinarily a json.Unmarshal into the caller's on-disk shape,
// populating whatever local variables the caller closed over. Its error
// is wrapped identically to a Load failure: to an operator, "the
// document exists but won't parse" and "the document exists but won't
// read" call for the same response.
func Open(ctx context.Context, b Backend, name string, decode func([]byte) error) (version int64, existed bool, err error) {
	data, version, err := LoadDocument(ctx, b)
	if err != nil {
		return 0, false, &StartupError{Store: name, Location: b.Describe(), Err: err}
	}
	if data == nil {
		return 0, false, nil
	}
	if err := decode(data); err != nil {
		return 0, false, &StartupError{Store: name, Location: b.Describe(), Err: err}
	}
	return version, true, nil
}
