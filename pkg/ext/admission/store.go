package admission

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

var defaultPersistFile = model.RuntimeRelPath("admission.json")

type persistedState struct {
	Mode          model.AdmissionMode    `json:"mode"`
	ScopeTiers    []string               `json:"scopeTiers"`
	HasScopeTiers bool                   `json:"hasScopeTiers,omitempty"`
	Blacklist     []model.AdmissionEntry `json:"blacklist,omitempty"`
	Whitelist     []model.AdmissionEntry `json:"whitelist,omitempty"`
}

// Store maintains runtime blacklist/whitelist admission rules with optional TTL expiry
// and os.Root-sandboxed JSON persistence.
type Store struct {
	mu         sync.RWMutex
	localDir   string
	filePath   string
	mode       model.AdmissionMode
	scopeTiers map[string]bool
	blacklist  map[string]model.AdmissionEntry
	whitelist  map[string]model.AdmissionEntry
}

// NewStore initializes an admission Store from cfg and loads any persisted entries under localDir.
func NewStore(localDir string, cfg *model.AdmissionConfig) (*Store, error) {
	mode := model.AdmissionModeDenylist
	var scopeList []string
	filePath := defaultPersistFile
	if cfg != nil {
		if m, err := normalizeMode(cfg.Mode); err != nil {
			return nil, err
		} else if m != "" {
			mode = m
		}
		scopeList = cfg.ScopeTiers
		if strings.TrimSpace(cfg.FilePath) != "" {
			filePath = strings.TrimSpace(cfg.FilePath)
		}
	}

	s := &Store{
		localDir:   strings.TrimSpace(localDir),
		filePath:   filePath,
		mode:       mode,
		scopeTiers: makeScopeSet(scopeList),
		blacklist:  make(map[string]model.AdmissionEntry),
		whitelist:  make(map[string]model.AdmissionEntry),
	}

	if cfg != nil {
		now := time.Now().UTC()
		for _, e := range cfg.Blacklist {
			if pid := strings.TrimSpace(e.PeerID); pid != "" {
				e.PeerID = pid
				if e.CreatedAt.IsZero() {
					e.CreatedAt = now
				}
				s.blacklist[pid] = e
			}
		}
		for _, e := range cfg.Whitelist {
			if pid := strings.TrimSpace(e.PeerID); pid != "" {
				e.PeerID = pid
				if e.CreatedAt.IsZero() {
					e.CreatedAt = now
				}
				s.whitelist[pid] = e
			}
		}
	}

	if err := s.loadPersisted(); err != nil {
		return nil, err
	}
	return s, nil
}

func normalizeMode(m model.AdmissionMode) (model.AdmissionMode, error) {
	raw := strings.ToLower(strings.TrimSpace(string(m)))
	if raw == "" {
		return "", nil
	}
	switch model.AdmissionMode(raw) {
	case model.AdmissionModeDenylist, model.AdmissionModeAllowlist:
		return model.AdmissionMode(raw), nil
	default:
		return "", fmt.Errorf("ext/admission: invalid mode %q (allowed: denylist, allowlist)", m)
	}
}

func makeScopeSet(tiers []string) map[string]bool {
	if len(tiers) == 0 {
		return nil
	}
	out := make(map[string]bool, len(tiers))
	for _, t := range tiers {
		if norm := strings.ToLower(strings.TrimSpace(t)); norm != "" {
			out[norm] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Evaluate checks whether req is permitted under the active blacklist/whitelist policy.
func (s *Store) Evaluate(req kernel.PeerAdmissionRequest) kernel.PeerAdmissionDecision {
	pid := strings.TrimSpace(req.PeerID)
	if pid == "" {
		return kernel.PeerAdmissionDecision{Allowed: true}
	}
	now := time.Now().UTC()

	s.mu.RLock()
	if len(s.scopeTiers) > 0 {
		tier := strings.ToLower(strings.TrimSpace(req.Tier))
		if tier != "" && !s.scopeTiers[tier] {
			s.mu.RUnlock()
			return kernel.PeerAdmissionDecision{Allowed: true}
		}
	}
	mode := s.mode
	blEntry, inBL := s.blacklist[pid]
	wlEntry, inWL := s.whitelist[pid]
	s.mu.RUnlock()

	if inBL {
		if blEntry.ExpiresAt != nil && !now.Before(*blEntry.ExpiresAt) {
			s.pruneExpiredAsync(now)
		} else {
			reason := "peer is blacklisted"
			if blEntry.Reason != "" {
				reason = "peer is blacklisted: " + blEntry.Reason
			}
			if blEntry.ExpiresAt != nil {
				reason = fmt.Sprintf("%s (until %s)", reason, blEntry.ExpiresAt.UTC().Format(time.RFC3339))
			}
			return kernel.PeerAdmissionDecision{Allowed: false, Reason: reason}
		}
	}

	if mode == model.AdmissionModeAllowlist {
		if !inWL {
			return kernel.PeerAdmissionDecision{Allowed: false, Reason: "peer is not in admission whitelist"}
		}
		if wlEntry.ExpiresAt != nil && !now.Before(*wlEntry.ExpiresAt) {
			s.pruneExpiredAsync(now)
			return kernel.PeerAdmissionDecision{Allowed: false, Reason: "peer whitelist entry expired"}
		}
	}
	return kernel.PeerAdmissionDecision{Allowed: true}
}

// PolicyView returns a deterministic snapshot of the current admission policy.
func (s *Store) PolicyView() model.AdmissionPolicyView {
	now := time.Now().UTC()
	s.pruneExpired(now)

	s.mu.RLock()
	defer s.mu.RUnlock()
	tiers := make([]string, 0, len(s.scopeTiers))
	for t := range s.scopeTiers {
		tiers = append(tiers, t)
	}
	sort.Strings(tiers)
	return model.AdmissionPolicyView{
		Enabled:    true,
		Mode:       s.mode,
		ScopeTiers: tiers,
		Blacklist:  sortedEntries(s.blacklist),
		Whitelist:  sortedEntries(s.whitelist),
	}
}

// SetPolicy updates the admission mode and optional scopeTiers and persists the change.
func (s *Store) SetPolicy(mode model.AdmissionMode, scopeTiers []string) error {
	norm, err := normalizeMode(mode)
	if err != nil {
		return err
	}
	if norm == "" {
		norm = model.AdmissionModeDenylist
	}
	s.mu.Lock()
	s.mode = norm
	s.scopeTiers = makeScopeSet(scopeTiers)
	err = s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	slog.Info("admission policy updated", "component", "admission", "mode", norm, "scopeTiers", scopeTiers)
	return nil
}

// Blacklist returns sorted active blacklist entries.
func (s *Store) Blacklist() []model.AdmissionEntry {
	s.pruneExpired(time.Now().UTC())
	s.mu.RLock()
	defer s.mu.RUnlock()
	return sortedEntries(s.blacklist)
}

// AddBlacklist inserts or updates a blacklist entry, persists it, and immediately kicks the peer
// across all registered subsystems (Cluster control, signaling, relay, and data planes).
func (s *Store) AddBlacklist(peerID, reason string, ttl time.Duration) (model.AdmissionEntry, bool, error) {
	pid := strings.TrimSpace(peerID)
	if pid == "" {
		return model.AdmissionEntry{}, false, fmt.Errorf("ext/admission: peerId is required")
	}
	now := time.Now().UTC()
	entry := model.AdmissionEntry{
		PeerID:    pid,
		Reason:    strings.TrimSpace(reason),
		CreatedAt: now,
	}
	if ttl > 0 {
		exp := now.Add(ttl)
		entry.ExpiresAt = &exp
	}

	s.mu.Lock()
	prev, hadPrev := s.blacklist[pid]
	s.blacklist[pid] = entry
	err := s.persistLocked()
	if err != nil {
		if hadPrev {
			s.blacklist[pid] = prev
		} else {
			delete(s.blacklist, pid)
		}
		s.mu.Unlock()
		return model.AdmissionEntry{}, false, err
	}
	s.mu.Unlock()

	kicked := kernel.DefaultRegistry().KickPeer(pid, "blacklisted")
	slog.Info("admission peer blacklisted", "component", "admission", "peerId", pid, "kicked", kicked, "ttlSec", int(ttl.Seconds()))
	return entry, kicked, nil
}

// RemoveBlacklist removes peerID from the blacklist and persists the change.
func (s *Store) RemoveBlacklist(peerID string) (bool, error) {
	pid := strings.TrimSpace(peerID)
	if pid == "" {
		return false, nil
	}
	s.mu.Lock()
	prev, existed := s.blacklist[pid]
	delete(s.blacklist, pid)
	err := s.persistLocked()
	if err != nil {
		if existed {
			s.blacklist[pid] = prev
		}
		s.mu.Unlock()
		return false, err
	}
	s.mu.Unlock()
	if existed {
		slog.Info("admission peer removed from blacklist", "component", "admission", "peerId", pid)
	}
	return existed, nil
}

// Whitelist returns sorted active whitelist entries.
func (s *Store) Whitelist() []model.AdmissionEntry {
	s.pruneExpired(time.Now().UTC())
	s.mu.RLock()
	defer s.mu.RUnlock()
	return sortedEntries(s.whitelist)
}

// AddWhitelist inserts or updates a whitelist entry and persists it.
func (s *Store) AddWhitelist(peerID, reason string, ttl time.Duration) (model.AdmissionEntry, error) {
	pid := strings.TrimSpace(peerID)
	if pid == "" {
		return model.AdmissionEntry{}, fmt.Errorf("ext/admission: peerId is required")
	}
	now := time.Now().UTC()
	entry := model.AdmissionEntry{
		PeerID:    pid,
		Reason:    strings.TrimSpace(reason),
		CreatedAt: now,
	}
	if ttl > 0 {
		exp := now.Add(ttl)
		entry.ExpiresAt = &exp
	}

	s.mu.Lock()
	prev, hadPrev := s.whitelist[pid]
	s.whitelist[pid] = entry
	err := s.persistLocked()
	if err != nil {
		if hadPrev {
			s.whitelist[pid] = prev
		} else {
			delete(s.whitelist, pid)
		}
		s.mu.Unlock()
		return model.AdmissionEntry{}, err
	}
	s.mu.Unlock()
	slog.Info("admission peer whitelisted", "component", "admission", "peerId", pid, "ttlSec", int(ttl.Seconds()))
	return entry, nil
}

// RemoveWhitelist removes peerID from the whitelist, persists the change, and immediately kicks
// peerID when operating in allowlist mode.
func (s *Store) RemoveWhitelist(peerID string) (bool, bool, error) {
	pid := strings.TrimSpace(peerID)
	if pid == "" {
		return false, false, nil
	}
	s.mu.Lock()
	prev, existed := s.whitelist[pid]
	delete(s.whitelist, pid)
	isAllowlist := s.mode == model.AdmissionModeAllowlist
	err := s.persistLocked()
	if err != nil {
		if existed {
			s.whitelist[pid] = prev
		}
		s.mu.Unlock()
		return false, false, err
	}
	s.mu.Unlock()
	kicked := false
	if existed && isAllowlist {
		kicked = kernel.DefaultRegistry().KickPeer(pid, "whitelist_removed")
	}
	if existed {
		slog.Info("admission peer removed from whitelist", "component", "admission", "peerId", pid, "kicked", kicked)
	}
	return existed, kicked, nil
}

func (s *Store) pruneExpired(now time.Time) {
	s.mu.Lock()
	changed := s.pruneExpiredLocked(now)
	if changed {
		_ = s.persistLocked()
	}
	s.mu.Unlock()
}

// pruneExpiredAsync removes expired entries in memory quickly without blocking
// the cluster handshake hot path on disk fsync.
func (s *Store) pruneExpiredAsync(now time.Time) {
	s.mu.Lock()
	changed := s.pruneExpiredLocked(now)
	s.mu.Unlock()
	if changed {
		go func() {
			s.mu.Lock()
			_ = s.persistLocked()
			s.mu.Unlock()
		}()
	}
}

func (s *Store) pruneExpiredLocked(now time.Time) bool {
	changed := false
	for pid, e := range s.blacklist {
		if e.ExpiresAt != nil && !now.Before(*e.ExpiresAt) {
			delete(s.blacklist, pid)
			changed = true
		}
	}
	for pid, e := range s.whitelist {
		if e.ExpiresAt != nil && !now.Before(*e.ExpiresAt) {
			delete(s.whitelist, pid)
			changed = true
		}
	}
	return changed
}

func (s *Store) loadPersisted() error {
	if s.localDir == "" || s.filePath == "" {
		return nil
	}
	raw, exists, err := model.ReadWorkspaceFile(s.localDir, s.filePath)
	if err != nil {
		return fmt.Errorf("ext/admission: read %q: %w", s.filePath, err)
	}
	if !exists {
		return nil
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("ext/admission: parse %q: %w", s.filePath, err)
	}
	if norm, err := normalizeMode(st.Mode); err == nil && norm != "" {
		s.mode = norm
	}
	// When the persisted file exists and parses cleanly, persisted state is authoritative so
	// runtime scopeTiers widening (to []) and static blacklist/whitelist removals survive restart.
	if st.HasScopeTiers || st.ScopeTiers != nil {
		s.scopeTiers = makeScopeSet(st.ScopeTiers)
	}
	now := time.Now().UTC()
	s.blacklist = make(map[string]model.AdmissionEntry, len(st.Blacklist))
	for _, e := range st.Blacklist {
		if pid := strings.TrimSpace(e.PeerID); pid != "" && (e.ExpiresAt == nil || now.Before(*e.ExpiresAt)) {
			e.PeerID = pid
			s.blacklist[pid] = e
		}
	}
	s.whitelist = make(map[string]model.AdmissionEntry, len(st.Whitelist))
	for _, e := range st.Whitelist {
		if pid := strings.TrimSpace(e.PeerID); pid != "" && (e.ExpiresAt == nil || now.Before(*e.ExpiresAt)) {
			e.PeerID = pid
			s.whitelist[pid] = e
		}
	}
	return nil
}

func (s *Store) persistLocked() error {
	if s.localDir == "" || s.filePath == "" {
		return nil
	}
	tiers := make([]string, 0, len(s.scopeTiers))
	for t := range s.scopeTiers {
		tiers = append(tiers, t)
	}
	sort.Strings(tiers)
	st := persistedState{
		Mode:          s.mode,
		ScopeTiers:    tiers,
		HasScopeTiers: true,
		Blacklist:     sortedEntries(s.blacklist),
		Whitelist:     sortedEntries(s.whitelist),
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return model.WriteWorkspaceFile(s.localDir, s.filePath, data, 0o600)
}

func sortedEntries(m map[string]model.AdmissionEntry) []model.AdmissionEntry {
	out := make([]model.AdmissionEntry, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out
}
