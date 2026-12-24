package rule

import "github.com/ardikabs/anydiff/pkg/detector"

// DigestEnvBuilds reports how many times the digest env behind d has been
// built by the Build call that produced d.
func DigestEnvBuilds(d detector.Detector) int64 {
	return d.(*ruleDetector).digestEnv.builds.Load()
}

// SwapFieldCheck replaces the load-time field check with f, which sees only the
// `when`, and returns a function that puts the original back. Tests that use it
// must not run in parallel.
func SwapFieldCheck(f func(when string) ([]FieldIssue, error)) (restore func()) {
	orig := fieldCheck
	fieldCheck = func(when string, _ *fieldSchema) ([]FieldIssue, error) { return f(when) }
	return func() { fieldCheck = orig }
}
