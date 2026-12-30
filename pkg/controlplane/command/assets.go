package command

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	certsSubdirName  = "certs"
	maxCertUploadLen = 256 << 10 // 256 KiB cap for PEM uploads and reads
	maxKeygenBodyLen = 64 << 10  // 64 KiB cap for keygen requests
)

func isSafeAssetName(name string) bool {
	if len(name) == 0 || len(name) > 64 || name[0] == '.' || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeDNSName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '*'
		if !ok {
			return false
		}
	}
	return true
}

func (c *Cmd) workspaceDir() (string, error) {
	if c._sdk == nil || c._sdk.Config() == nil || strings.TrimSpace(c._sdk.Config().LocalDir) == "" {
		return "", errors.New("workspace directory is not configured")
	}
	return c._sdk.Config().LocalDir, nil
}

func openCertsRoot(workspaceDir string, create bool) (*os.Root, *os.Root, error) {
	wsRoot, err := model.OpenWorkspaceRoot(workspaceDir)
	if err != nil {
		return nil, nil, err
	}
	if create {
		if mkErr := wsRoot.Mkdir(certsSubdirName, 0o750); mkErr != nil && !os.IsExist(mkErr) {
			_ = wsRoot.Close()
			return nil, nil, mkErr
		}
	}
	certsRoot, err := wsRoot.OpenRoot(certsSubdirName)
	if err != nil {
		_ = wsRoot.Close()
		return nil, nil, err
	}
	return wsRoot, certsRoot, nil
}

func parseLeafCertMeta(name string, certPEM []byte, hasKey bool) (*model.CertAssetMeta, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid PEM certificate block")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse X.509 certificate: %w", err)
	}
	sum := sha256.Sum256(leaf.Raw)
	ips := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		ips = append(ips, ip.String())
	}
	meta := &model.CertAssetMeta{
		Name:        name,
		CertFile:    certsSubdirName + "/" + name + ".crt",
		Subject:     leaf.Subject.String(),
		DNSNames:    append([]string(nil), leaf.DNSNames...),
		IPAddresses: ips,
		NotBefore:   leaf.NotBefore.UTC(),
		NotAfter:    leaf.NotAfter.UTC(),
		SHA256:      hex.EncodeToString(sum[:]),
		HasKey:      hasKey,
		Protected:   leaf.IsCA,
	}
	if hasKey {
		meta.KeyFile = certsSubdirName + "/" + name + ".key"
	}
	return meta, nil
}

// collectProtectedCertNames gathers normalized asset base names (lowercased) under certs/
// that are referenced by system-level ManagerConfig.Identity or ManagerConfig.API TLS paths.
func (c *Cmd) collectProtectedCertNames(wsDir string) map[string]string {
	protected := make(map[string]string)
	if c == nil || c._sdk == nil || c._sdk.Config() == nil {
		return protected
	}
	mc := c._sdk.Config()
	absWs, _ := filepath.Abs(wsDir)
	evalWs, _ := filepath.EvalSymlinks(absWs)

	addPath := func(rawPath, reason string) {
		rawPath = strings.TrimSpace(rawPath)
		if rawPath == "" {
			return
		}
		var rel string
		if filepath.IsAbs(rawPath) {
			cleanAbs := filepath.Clean(rawPath)
			if absWs != "" {
				if r, err := filepath.Rel(absWs, cleanAbs); err == nil && !strings.HasPrefix(r, "..") {
					rel = r
				}
			}
			if rel == "" && evalWs != "" {
				if evalPath, err := filepath.EvalSymlinks(cleanAbs); err == nil {
					if r, err := filepath.Rel(evalWs, evalPath); err == nil && !strings.HasPrefix(r, "..") {
						rel = r
					}
				}
			}
			if rel == "" {
				return
			}
		} else {
			rel = filepath.Clean(rawPath)
		}
		rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
		prefix := certsSubdirName + "/"
		if !strings.HasPrefix(rel, prefix) {
			return
		}
		rem := strings.TrimPrefix(rel, prefix)
		if rem == "" || strings.Contains(rem, "/") {
			return
		}
		base := rem
		for _, ext := range []string{".crt", ".key", ".pem"} {
			if strings.HasSuffix(strings.ToLower(base), ext) {
				base = base[:len(base)-len(ext)]
				break
			}
		}
		if base != "" {
			if _, exists := protected[strings.ToLower(base)]; !exists {
				protected[strings.ToLower(base)] = reason
			}
		}
		if rem != base {
			if _, exists := protected[strings.ToLower(rem)]; !exists {
				protected[strings.ToLower(rem)] = reason
			}
		}
	}

	if id := mc.Identity; id != nil {
		addPath(id.CACertPath, "cluster identity CA certificate (identity.caCertPath)")
		addPath(id.CAKeyPath, "cluster identity CA private key (identity.caKeyPath)")
		addPath(id.CertPath, "node identity certificate (identity.certPath)")
		addPath(id.KeyPath, "node identity private key (identity.keyPath)")
		addPath(id.CRLPath, "cluster identity CRL (identity.crlPath)")
	}
	if apiCfg := mc.API; apiCfg != nil {
		addPath(apiCfg.CertFile, "management API TLS certificate (api.certFile)")
		addPath(apiCfg.KeyFile, "management API TLS private key (api.keyFile)")
	}
	return protected
}

func isOnDiskCACert(certsRoot *os.Root, name string) bool {
	if certsRoot == nil || !isSafeAssetName(name) {
		return false
	}
	f, err := certsRoot.Open(name + ".crt")
	if err != nil {
		return false
	}
	bs, rerr := io.ReadAll(io.LimitReader(f, maxCertUploadLen+1))
	_ = f.Close()
	if rerr != nil || len(bs) > maxCertUploadLen {
		return false
	}
	block, _ := pem.Decode(bs)
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return leaf.IsCA
}

// protectedCertReason returns a non-empty reason if asset name is a system-managed
// identity/API TLS certificate or an on-disk CA certificate under certs/.
func (c *Cmd) protectedCertReason(wsDir, name string) string {
	protected := c.collectProtectedCertNames(wsDir)
	if reason, ok := protected[strings.ToLower(name)]; ok {
		return reason
	}
	wsRoot, certsRoot, err := openCertsRoot(wsDir, false)
	if err != nil {
		return ""
	}
	defer certsRoot.Close()
	defer wsRoot.Close()
	if isOnDiskCACert(certsRoot, name) {
		return "CA certificate (isCA=true)"
	}
	return ""
}

func saveCertAsset(workspaceDir, name string, certPEM, keyPEM []byte) (*model.CertAssetMeta, error) {
	if !isSafeAssetName(name) {
		return nil, fmt.Errorf("invalid certificate asset name %q (allowed: 1-64 chars of [A-Za-z0-9._-] without leading dot or '..')", name)
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, errors.New("both certPem and keyPem are required")
	}
	if len(certPEM) > maxCertUploadLen || len(keyPEM) > maxCertUploadLen {
		return nil, errors.New("certificate or key PEM exceeds 256 KiB limit")
	}
	// Cryptographically verify that certificate and private key match before touching disk.
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("certificate and private key mismatch or invalid PEM: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("certificate chain is empty")
	}
	meta, err := parseLeafCertMeta(name, certPEM, true)
	if err != nil {
		return nil, err
	}

	wsRoot, certsRoot, err := openCertsRoot(workspaceDir, true)
	if err != nil {
		return nil, err
	}
	defer certsRoot.Close()
	defer wsRoot.Close()

	// Write private key and certificate atomically via temp files inside os.Root confinement.
	tmpKey := ".tmp-" + name + ".key"
	tmpCrt := ".tmp-" + name + ".crt"
	kf, err := certsRoot.OpenFile(tmpKey, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("write private key: %w", err)
	}
	if _, err := kf.Write(keyPEM); err != nil {
		_ = kf.Close()
		_ = certsRoot.Remove(tmpKey)
		return nil, err
	}
	if err := kf.Close(); err != nil {
		_ = certsRoot.Remove(tmpKey)
		return nil, err
	}

	cf, err := certsRoot.OpenFile(tmpCrt, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		_ = certsRoot.Remove(tmpKey)
		return nil, fmt.Errorf("write certificate: %w", err)
	}
	if _, err := cf.Write(certPEM); err != nil {
		_ = cf.Close()
		_ = certsRoot.Remove(tmpKey)
		_ = certsRoot.Remove(tmpCrt)
		return nil, err
	}
	if err := cf.Close(); err != nil {
		_ = certsRoot.Remove(tmpKey)
		_ = certsRoot.Remove(tmpCrt)
		return nil, err
	}
	if err := certsRoot.Rename(tmpKey, name+".key"); err != nil {
		_ = certsRoot.Remove(tmpKey)
		_ = certsRoot.Remove(tmpCrt)
		return nil, fmt.Errorf("commit private key: %w", err)
	}
	if err := certsRoot.Rename(tmpCrt, name+".crt"); err != nil {
		_ = certsRoot.Remove(tmpCrt)
		return nil, fmt.Errorf("commit certificate: %w", err)
	}

	return meta, nil
}

func (c *Cmd) handleAPIv1CertAssets(w http.ResponseWriter, r *http.Request, tail string) {
	wsDir, err := c.workspaceDir()
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "WORKSPACE_UNAVAILABLE", err.Error(), nil)
		return
	}

	switch {
	case tail == "" && r.Method == http.MethodGet:
		c.handleListCertAssets(w, wsDir)
	case tail == "" && r.Method == http.MethodPost:
		c.handleUploadCertAsset(w, r, wsDir)
	case strings.HasPrefix(tail, "/") && r.Method == http.MethodDelete:
		name := strings.TrimPrefix(tail, "/")
		c.handleDeleteCertAsset(w, r, wsDir, name)
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "unsupported method on /api/v1/assets/certs", nil)
	}
}

func (c *Cmd) handleListCertAssets(w http.ResponseWriter, wsDir string) {
	wsRoot, certsRoot, err := openCertsRoot(wsDir, false)
	if err != nil {
		if os.IsNotExist(err) {
			writeAPIJSON(w, http.StatusOK, []model.CertAssetMeta{})
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "CERTS_LIST_FAILED", err.Error(), nil)
		return
	}
	defer certsRoot.Close()
	defer wsRoot.Close()

	dirFile, err := certsRoot.Open(".")
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "CERTS_LIST_FAILED", err.Error(), nil)
		return
	}
	defer dirFile.Close()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "CERTS_LIST_FAILED", err.Error(), nil)
		return
	}

	protected := c.collectProtectedCertNames(wsDir)
	list := make([]model.CertAssetMeta, 0)
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		fn := entry.Name()
		if !strings.HasSuffix(fn, ".crt") {
			continue
		}
		name := strings.TrimSuffix(fn, ".crt")
		if !isSafeAssetName(name) {
			continue
		}
		f, err := certsRoot.Open(fn)
		if err != nil {
			continue
		}
		bs, rerr := io.ReadAll(io.LimitReader(f, maxCertUploadLen+1))
		_ = f.Close()
		if rerr != nil || len(bs) > maxCertUploadLen {
			continue
		}
		hasKey := false
		if st, serr := certsRoot.Stat(name + ".key"); serr == nil && st.Mode().IsRegular() {
			hasKey = true
		}
		meta, perr := parseLeafCertMeta(name, bs, hasKey)
		if perr != nil {
			continue
		}
		if _, isSys := protected[strings.ToLower(name)]; isSys {
			meta.Protected = true
		}
		list = append(list, *meta)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	writeAPIJSON(w, http.StatusOK, list)
}

func (c *Cmd) handleUploadCertAsset(w http.ResponseWriter, r *http.Request, wsDir string) {
	var req model.CertUploadRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxCertUploadLen*2)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	name := strings.TrimSpace(req.Name)
	if !isSafeAssetName(name) {
		writeAPIError(w, http.StatusBadRequest, "INVALID_CERT_NAME", fmt.Sprintf("invalid certificate asset name %q (allowed: 1-64 chars of [A-Za-z0-9._-] without leading dot or '..')", name), nil)
		return
	}
	if reason := c.protectedCertReason(wsDir, name); reason != "" {
		writeAPIError(w, http.StatusForbidden, "SYSTEM_CERT_PROTECTED",
			fmt.Sprintf("certificate %q is protected (%s) and cannot be overwritten via /api/v1/assets/certs", name, reason),
			map[string]any{"name": name, "reason": reason})
		return
	}
	meta, err := saveCertAsset(wsDir, name, []byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "CERT_UPLOAD_FAILED", err.Error(), nil)
		return
	}
	slog.Info("managed TLS cert saved", "component", "api", "name", meta.Name, "sha256", meta.SHA256)
	writeAPIJSON(w, http.StatusOK, meta)
}

func (c *Cmd) handleDeleteCertAsset(w http.ResponseWriter, r *http.Request, wsDir, name string) {
	if !isSafeAssetName(name) {
		writeAPIError(w, http.StatusBadRequest, "INVALID_CERT_NAME", "invalid certificate asset name", nil)
		return
	}
	if reason := c.protectedCertReason(wsDir, name); reason != "" {
		writeAPIError(w, http.StatusForbidden, "SYSTEM_CERT_PROTECTED",
			fmt.Sprintf("certificate %q is protected (%s) and cannot be deleted via /api/v1/assets/certs", name, reason),
			map[string]any{"name": name, "reason": reason})
		return
	}
	wsRoot, certsRoot, err := openCertsRoot(wsDir, false)
	if err != nil {
		if os.IsNotExist(err) {
			writeAPIError(w, http.StatusNotFound, "CERT_NOT_FOUND", "certificate not found", nil)
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "CERT_DELETE_FAILED", err.Error(), nil)
		return
	}
	defer certsRoot.Close()
	defer wsRoot.Close()

	_, crtErr := certsRoot.Stat(name + ".crt")
	_, keyErr := certsRoot.Stat(name + ".key")
	if os.IsNotExist(crtErr) && os.IsNotExist(keyErr) {
		writeAPIError(w, http.StatusNotFound, "CERT_NOT_FOUND", "certificate not found: "+name, nil)
		return
	}

	// Refuse deleting certs actively referenced by any service config unless ?force=true.
	if !strings.EqualFold(r.URL.Query().Get("force"), "true") {
		crtRef := certsSubdirName + "/" + name + ".crt"
		keyRef := certsSubdirName + "/" + name + ".key"
		var usedBy []string
		for _, svc := range c._sdk.EditViewService() {
			raw, rerr := c._sdk.EditReadRaw(svc.Path)
			if rerr != nil {
				continue
			}
			txt := string(raw)
			if strings.Contains(txt, crtRef) || strings.Contains(txt, keyRef) {
				usedBy = append(usedBy, svc.Path)
			}
		}
		if len(usedBy) > 0 {
			sort.Strings(usedBy)
			writeAPIError(w, http.StatusConflict, "CERT_IN_USE", "certificate is referenced by active service configs; pass ?force=true to delete anyway", map[string]any{"usedBy": usedBy})
			return
		}
	}

	if err := certsRoot.Remove(name + ".crt"); err != nil && !os.IsNotExist(err) {
		writeAPIError(w, http.StatusInternalServerError, "CERT_DELETE_FAILED", err.Error(), nil)
		return
	}
	if err := certsRoot.Remove(name + ".key"); err != nil && !os.IsNotExist(err) {
		writeAPIError(w, http.StatusInternalServerError, "CERT_DELETE_FAILED", err.Error(), nil)
		return
	}
	slog.Info("managed TLS cert deleted", "component", "api", "name", name)
	writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name})
}

func (c *Cmd) handleAPIv1Keygen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST", nil)
		return
	}
	// Never allow proxies or browsers to cache generated private keys.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	var req model.KeygenRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxKeygenBodyLen)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}

	kind := strings.ToLower(strings.TrimSpace(req.Type))
	if kind == "self_signed_tls" {
		certPEM, keyPEM, err := generateSelfSignedTLS(req.DNSNames, req.IPAddresses, req.TTLDays)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "KEYGEN_FAILED", err.Error(), nil)
			return
		}
		res := &model.KeygenResult{
			Type:    "self_signed_tls",
			CertPEM: string(certPEM),
			KeyPEM:  string(keyPEM),
		}
		if saveAs := strings.TrimSpace(req.SaveAs); saveAs != "" {
			wsDir, werr := c.workspaceDir()
			if werr != nil {
				writeAPIError(w, http.StatusServiceUnavailable, "WORKSPACE_UNAVAILABLE", werr.Error(), nil)
				return
			}
			if !isSafeAssetName(saveAs) {
				writeAPIError(w, http.StatusBadRequest, "INVALID_CERT_NAME", fmt.Sprintf("invalid certificate asset name %q (allowed: 1-64 chars of [A-Za-z0-9._-] without leading dot or '..')", saveAs), nil)
				return
			}
			if reason := c.protectedCertReason(wsDir, saveAs); reason != "" {
				writeAPIError(w, http.StatusForbidden, "SYSTEM_CERT_PROTECTED",
					fmt.Sprintf("certificate %q is protected (%s) and cannot be overwritten via /api/v1/tools/keygen", saveAs, reason),
					map[string]any{"name": saveAs, "reason": reason})
				return
			}
			meta, serr := saveCertAsset(wsDir, saveAs, certPEM, keyPEM)
			if serr != nil {
				writeAPIError(w, http.StatusBadRequest, "CERT_SAVE_FAILED", serr.Error(), nil)
				return
			}
			res.SavedCert = meta
			slog.Info("generated and saved self-signed TLS cert", "component", "api", "name", meta.Name, "sha256", meta.SHA256)
		}
		writeAPIJSON(w, http.StatusOK, res)
		return
	}

	if res, handled, err := kernel.DefaultRegistry().GenerateKey(kind, req); handled {
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "KEYGEN_FAILED", err.Error(), nil)
			return
		}
		writeAPIJSON(w, http.StatusOK, res)
		return
	}

	allowed := append([]string{"self_signed_tls"}, kernel.DefaultRegistry().KeygenTypes()...)
	writeAPIError(w, http.StatusBadRequest, "INVALID_KEYGEN_TYPE", fmt.Sprintf("unsupported keygen type %q (allowed: %s)", req.Type, strings.Join(allowed, ", ")), nil)
}

func generateSelfSignedTLS(dnsNames, ipAddrs []string, ttlDays int) ([]byte, []byte, error) {
	if len(dnsNames) > 32 {
		return nil, nil, errors.New("too many dnsNames (max 32)")
	}
	if len(ipAddrs) > 16 {
		return nil, nil, errors.New("too many ipAddresses (max 16)")
	}
	cleanDNS := make([]string, 0, len(dnsNames))
	for _, d := range dnsNames {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if !isSafeDNSName(d) {
			return nil, nil, fmt.Errorf("invalid DNS name %q", d)
		}
		cleanDNS = append(cleanDNS, d)
	}
	cleanIPs := make([]net.IP, 0, len(ipAddrs))
	for _, rawIP := range ipAddrs {
		rawIP = strings.TrimSpace(rawIP)
		if rawIP == "" {
			continue
		}
		ip := net.ParseIP(rawIP)
		if ip == nil {
			return nil, nil, fmt.Errorf("invalid IP address %q", rawIP)
		}
		cleanIPs = append(cleanIPs, ip)
	}
	if len(cleanDNS) == 0 && len(cleanIPs) == 0 {
		cleanDNS = []string{"localhost"}
	}
	if ttlDays <= 0 {
		ttlDays = 365
	}
	if ttlDays > 3650 {
		ttlDays = 3650
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	cn := "nexxara.local"
	if len(cleanDNS) > 0 {
		cn = cleanDNS[0]
	} else if len(cleanIPs) > 0 {
		cn = cleanIPs[0].String()
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Nexxara"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(ttlDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              cleanDNS,
		IPAddresses:           cleanIPs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return certPEM, keyPEM, nil
}
