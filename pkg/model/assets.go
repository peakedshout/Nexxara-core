package model

import "time"

// CertAssetMeta describes a workspace-managed TLS certificate stored under certs/ inside os.Root.
// Private key material is NEVER included in this metadata structure.
type CertAssetMeta struct {
	Name        string    `json:"name" yaml:"name"`
	CertFile    string    `json:"certFile" yaml:"certFile"`
	KeyFile     string    `json:"keyFile,omitempty" yaml:"keyFile,omitempty"`
	Subject     string    `json:"subject,omitempty" yaml:"subject,omitempty"`
	DNSNames    []string  `json:"dnsNames,omitempty" yaml:"dnsNames,omitempty"`
	IPAddresses []string  `json:"ipAddresses,omitempty" yaml:"ipAddresses,omitempty"`
	NotBefore   time.Time `json:"notBefore" yaml:"notBefore"`
	NotAfter    time.Time `json:"notAfter" yaml:"notAfter"`
	SHA256      string    `json:"sha256" yaml:"sha256"`
	HasKey      bool      `json:"hasKey" yaml:"hasKey"`
	Protected   bool      `json:"protected,omitempty" yaml:"protected,omitempty"`
}

// CertUploadRequest is the request payload for POST /api/v1/assets/certs.
type CertUploadRequest struct {
	Name    string `json:"name" yaml:"name"`
	CertPEM string `json:"certPem" yaml:"certPem"`
	KeyPEM  string `json:"keyPem" yaml:"keyPem"`
}

// GeoAssetMeta describes a workspace-managed Geo .dat file stored under geodata/ inside os.Root.
type GeoAssetMeta struct {
	Name      string    `json:"name" yaml:"name"`
	File      string    `json:"file" yaml:"file"`
	Kind      string    `json:"kind" yaml:"kind"` // "geoip" | "geosite" | "custom"
	SizeBytes int64     `json:"sizeBytes" yaml:"sizeBytes"`
	SHA256    string    `json:"sha256" yaml:"sha256"`
	UpdatedAt time.Time `json:"updatedAt" yaml:"updatedAt"`
	CodeCount int       `json:"codeCount,omitempty" yaml:"codeCount,omitempty"`
	Source    string    `json:"source,omitempty" yaml:"source,omitempty"`
	Tags      []string  `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// GeoAssetMetaPatchRequest is the request payload for PATCH /api/v1/assets/geo/{name}.
// Non-nil fields overwrite existing metadata (empty string / empty slice clears the field).
type GeoAssetMetaPatchRequest struct {
	Source *string   `json:"source,omitempty"`
	Tags   *[]string `json:"tags,omitempty"`
}

// GeoCodesResponse is returned by GET /api/v1/assets/geo/{name}/codes.
type GeoCodesResponse struct {
	Name   string   `json:"name"`
	SHA256 string   `json:"sha256"`
	Total  int      `json:"total"`
	Codes  []string `json:"codes"`
}

// GeoUploadInitRequest is the request payload for POST /api/v1/assets/geo/{name}/uploads.
// TotalBytes is the total byte length of the uploaded payload stream (compressed length when Gzip=true).
// SHA256 is always the expected lowercase hex SHA-256 of the uncompressed .dat file.
type GeoUploadInitRequest struct {
	TotalBytes int64    `json:"totalBytes"`
	SHA256     string   `json:"sha256,omitempty"`
	Gzip       bool     `json:"gzip,omitempty"`
	Source     string   `json:"source,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

// GeoUploadInitResponse is returned by POST /api/v1/assets/geo/{name}/uploads.
type GeoUploadInitResponse struct {
	UploadID   string    `json:"uploadId"`
	ChunkBytes int       `json:"chunkBytes"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// DecodeRawConfigMap decodes YAML/JSON/TOML workspace config bytes into a generic map.
func DecodeRawConfigMap(bs []byte) (map[string]any, error) {
	return decodeRawConfigMap(bs)
}

// KeygenRequest is the request payload for POST /api/v1/tools/keygen.
type KeygenRequest struct {
	Type        string   `json:"type" yaml:"type"` // reality_x25519 | wireguard | self_signed_tls
	DNSNames    []string `json:"dnsNames,omitempty" yaml:"dnsNames,omitempty"`
	IPAddresses []string `json:"ipAddresses,omitempty" yaml:"ipAddresses,omitempty"`
	TTLDays     int      `json:"ttlDays,omitempty" yaml:"ttlDays,omitempty"`
	SaveAs      string   `json:"saveAs,omitempty" yaml:"saveAs,omitempty"` // optional certs/<name> storage for self_signed_tls
}

// KeygenResult is returned by POST /api/v1/tools/keygen (always served with Cache-Control: no-store).
type KeygenResult struct {
	Type       string         `json:"type" yaml:"type"`
	PrivateKey string         `json:"privateKey,omitempty" yaml:"privateKey,omitempty"`
	PublicKey  string         `json:"publicKey,omitempty" yaml:"publicKey,omitempty"`
	ShortID    string         `json:"shortId,omitempty" yaml:"shortId,omitempty"`
	CertPEM    string         `json:"certPem,omitempty" yaml:"certPem,omitempty"`
	KeyPEM     string         `json:"keyPem,omitempty" yaml:"keyPem,omitempty"`
	SavedCert  *CertAssetMeta `json:"savedCert,omitempty" yaml:"savedCert,omitempty"`
}
