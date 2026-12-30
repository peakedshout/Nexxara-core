package model

import "time"

// AdmissionMode defines the default policy applied by the peer admission plugin.
type AdmissionMode string

const (
	// AdmissionModeDenylist permits peers by default unless listed on the blacklist.
	AdmissionModeDenylist AdmissionMode = "denylist"
	// AdmissionModeAllowlist denies peers by default unless explicitly listed on the whitelist (and not blacklisted).
	AdmissionModeAllowlist AdmissionMode = "allowlist"
)

// AdmissionEntry represents a single peer rule in a blacklist or whitelist with optional expiry TTL.
type AdmissionEntry struct {
	PeerID    string     `json:"peerId" yaml:"peerId" toml:"peerId"`
	Reason    string     `json:"reason,omitempty" yaml:"reason,omitempty" toml:"reason,omitempty"`
	CreatedAt time.Time  `json:"createdAt,omitempty" yaml:"createdAt,omitempty" toml:"createdAt,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty" yaml:"expiresAt,omitempty" toml:"expiresAt,omitempty"`
}

// AdmissionConfig configures the optional peer admission extension (blacklist / whitelist / TTL).
type AdmissionConfig struct {
	Enable     bool             `json:"enable,omitempty" yaml:"enable,omitempty" toml:"enable,omitempty"`
	Mode       AdmissionMode    `json:"mode,omitempty" yaml:"mode,omitempty" toml:"mode,omitempty"`                   // denylist (default) | allowlist
	ScopeTiers []string         `json:"scopeTiers,omitempty" yaml:"scopeTiers,omitempty" toml:"scopeTiers,omitempty"` // optional tier filter (e.g. ["leaf"]); empty = all tiers
	FilePath   string           `json:"filePath,omitempty" yaml:"filePath,omitempty" toml:"filePath,omitempty"`       // optional workspace-relative persistence file (default "runtime/admission.json")
	Blacklist  []AdmissionEntry `json:"blacklist,omitempty" yaml:"blacklist,omitempty" toml:"blacklist,omitempty"`
	Whitelist  []AdmissionEntry `json:"whitelist,omitempty" yaml:"whitelist,omitempty" toml:"whitelist,omitempty"`
}

// AdmissionPolicyView is the API snapshot returned by GET /api/v1/admission/policy.
type AdmissionPolicyView struct {
	Enabled    bool             `json:"enabled"`
	Mode       AdmissionMode    `json:"mode"`
	ScopeTiers []string         `json:"scopeTiers"`
	Blacklist  []AdmissionEntry `json:"blacklist"`
	Whitelist  []AdmissionEntry `json:"whitelist"`
}
