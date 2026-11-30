package terraform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

// Plan is a slim representation of Terraform/OpenTofu JSON plan output.
// It intentionally omits planned_values and prior_state resource attribute values
// to minimize memory allocations and prevent inspecting unredacted prior state.
type Plan struct {
	PlanHash         string                     `json:"-"`
	FormatVersion    string                     `json:"format_version,omitempty"`
	TerraformVersion string                     `json:"terraform_version,omitempty"`
	OpenTofuVersion  string                     `json:"opentofu_version,omitempty"`
	ResourceDrift    []*tfjson.ResourceChange   `json:"resource_drift,omitempty"`
	ResourceChanges  []*tfjson.ResourceChange   `json:"resource_changes,omitempty"`
	OutputChanges    map[string]*tfjson.Change  `json:"output_changes,omitempty"`
	PriorState       *PriorState                `json:"prior_state,omitempty"`
	Config           *tfjson.Config             `json:"configuration,omitempty"`
	Checks           []tfjson.CheckResultStatic `json:"checks,omitempty"`
}

// PriorState decodes only the module hierarchy from plan.prior_state,
// discarding resource values and outputs.
type PriorState struct {
	FormatVersion    string            `json:"format_version,omitempty"`
	TerraformVersion string            `json:"terraform_version,omitempty"`
	Values           *PriorStateValues `json:"values,omitempty"`
}

// PriorStateValues holds the root module hierarchy of prior_state.
type PriorStateValues struct {
	RootModule *PriorStateModule `json:"root_module,omitempty"`
}

// PriorStateModule preserves only module addresses and child modules from prior_state.
type PriorStateModule struct {
	Address      string              `json:"address,omitempty"`
	ChildModules []*PriorStateModule `json:"child_modules,omitempty"`
}

// ParseFile reads and decodes a Terraform/OpenTofu JSON plan from a file path.
func ParseFile(path string) (*Plan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read plan file %q: %w", path, err)
	}
	return ParseBytes(data)
}

// ParseReader reads and decodes a Terraform/OpenTofu JSON plan from an io.Reader.
func ParseReader(r io.Reader) (*Plan, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read plan input: %w", err)
	}
	return ParseBytes(data)
}

// ParseBytes decodes and validates a Terraform/OpenTofu JSON plan from raw bytes.
func ParseBytes(data []byte) (*Plan, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("unexpected plan input: empty input")
	}
	if trimmed[0] != '{' {
		return nil, errors.New("unexpected plan input: root JSON value must be an object")
	}

	var plan Plan
	if err := json.Unmarshal(trimmed, &plan); err != nil {
		return nil, fmt.Errorf("decode plan JSON: %w", err)
	}

	if err := validateFormatVersion(plan.FormatVersion); err != nil {
		return nil, err
	}

	sum := sha256.Sum256(trimmed)
	plan.PlanHash = "sha256:" + hex.EncodeToString(sum[:])

	return &plan, nil
}

func validateFormatVersion(v string) error {
	if v == "" {
		return errors.New("unexpected plan input: format_version is missing")
	}

	// Strip pre-release or build metadata if present (e.g., "1.2.0-beta1").
	core := strings.SplitN(v, "-", 2)[0]
	core = strings.SplitN(core, "+", 2)[0]
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return fmt.Errorf("invalid format_version %q", v)
	}

	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return fmt.Errorf("invalid format_version %q", v)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return fmt.Errorf("invalid format_version %q", v)
	}
	if len(parts) == 3 {
		patch, err := strconv.Atoi(parts[2])
		if err != nil || patch < 0 {
			return fmt.Errorf("invalid format_version %q", v)
		}
	}

	// Supported Terraform/OpenTofu plan format versions: >= 0.1 and < 2.0.
	if (major == 0 && minor < 1) || major >= 2 {
		return fmt.Errorf("unsupported plan format_version %q: expected >= 0.1 and < 2.0", v)
	}

	return nil
}

// Tool reports which tool produced the plan and its version. OpenTofu plans
// carry opentofu_version alongside terraform_version.
func (p *Plan) Tool() (name, version string) {
	if p == nil {
		return "", ""
	}
	if p.OpenTofuVersion != "" {
		return "opentofu", p.OpenTofuVersion
	}
	return "terraform", p.TerraformVersion
}
