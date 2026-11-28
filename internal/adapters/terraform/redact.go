package terraform

import (
	"github.com/ardikabs/anydiff/internal/redact"
	tfjson "github.com/hashicorp/terraform-json"
)

// RedactChange performs in-place two-sided union redaction across before_sensitive
// and after_sensitive on a tfjson.Change, discarding raw sensitive values immediately.
func RedactChange(c *tfjson.Change) redact.Result {
	if c == nil {
		return redact.Result{}
	}
	res, newBefore, newAfter := redact.Tree(
		c.Before,
		c.After,
		c.BeforeSensitive,
		c.AfterSensitive,
		c.AfterUnknown,
	)
	c.Before = newBefore
	c.After = newAfter
	return res
}
