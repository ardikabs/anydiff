package render

import "github.com/ardikabs/anydiff/pkg/model"

// SGR parameters used by the table encoder. anydiff writes its own escape
// codes so colour never depends on pterm's global state.
const (
	sgrReset    = "0"
	sgrBold     = "1"
	sgrDim      = "2"
	sgrRed      = "31"
	sgrYellow   = "33"
	sgrBoldRed  = "1;31"
	sgrBadgeRed = "1;30;41"
	sgrBadgeYel = "1;30;43"
	sgrBadgeGrn = "1;30;42"
)

// sgr wraps text in the given SGR code when on is true; otherwise, or when
// code is empty, it returns text unchanged.
func sgr(on bool, code, text string) string {
	if !on || code == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[" + sgrReset + "m"
}

// severityCode returns the SGR code for a severity, or "" for an unknown one.
func severityCode(s model.Severity) string {
	switch s {
	case model.SeverityCritical:
		return sgrBoldRed
	case model.SeverityHigh:
		return sgrRed
	case model.SeverityMedium:
		return sgrYellow
	case model.SeverityLow:
		return sgrDim
	default:
		return ""
	}
}
