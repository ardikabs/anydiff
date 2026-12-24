package rule

import (
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/ardikabs/anydiff/pkg/hook"
	"github.com/ardikabs/anydiff/pkg/model"
)

// digestEnvCache holds the expr-ready form of one run's digest, shared by every
// expr rule that one Build call produces. Turning the digest into expr values is
// a full JSON round trip, so doing it once per run instead of once per rule is
// the whole point; the rest of a rule's env (anomalies, context, meta) is small
// and is built fresh each time.
//
// The cache belongs to one Build call and holds a single entry, keyed by the
// *model.Digest pointer, so a run's digest is normalized once and the entry
// for an earlier run is dropped, not accumulated. A rule set shared by
// goroutines that work on different digests stays correct but re-normalizes on
// every switch. It is safe for concurrent use.
//
// The entry is the digest as it was when first normalized, so the digest must
// not be mutated in place while detectors built by one Build call may still use
// the cached entry. Pass a new *model.Digest to get a fresh entry.
type digestEnvCache struct {
	mu     sync.Mutex
	digest *model.Digest
	value  any
	valid  bool

	// builds counts normalization attempts, failed ones included, so a test can
	// tell shared from per-rule work.
	builds atomic.Int64
}

// get returns the expr form of digest, normalizing it only when digest is not
// the one already held. A failed or panicking normalization leaves the held
// entry as it was.
func (c *digestEnvCache) get(digest *model.Digest) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.valid && c.digest == digest {
		return c.value, nil
	}
	c.builds.Add(1)
	value, err := normalizeDigest(digest)
	if err != nil {
		return nil, err
	}
	c.digest, c.value, c.valid = digest, value, true
	return value, nil
}

// normalizeDigest converts digest to the generic JSON values expr evaluates over,
// the same way hook.ExprEnv does for a whole request.
func normalizeDigest(digest *model.Digest) (any, error) {
	env, err := hook.ExprEnv(&hook.HookRequest{Data: map[string]any{"digest": digest}})
	if err != nil {
		return nil, err
	}
	data, ok := env["data"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("normalized env has no data object")
	}
	return data["digest"], nil
}
