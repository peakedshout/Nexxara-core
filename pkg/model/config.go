package model

// ManagerConfig defines manager runtime config.
type ManagerConfig struct {
	ConfigTag `json:"_nexxara,omitempty" yaml:"_nexxara,omitempty" toml:"_nexxara,omitempty" tag:"manager"`

	LocalDir string `json:"localDir,omitempty" yaml:"localDir,omitempty" toml:"localDir,omitempty" tc:"work local dir"`
	Key      string `json:"key,omitempty" yaml:"key,omitempty" toml:"key,omitempty" tc:"link handle crypto key"`
	Addr     string `json:"addr,omitempty" yaml:"addr,omitempty" toml:"addr,omitempty" tc:"link handle listen address"`
	Timeout  uint   `json:"timeout,omitempty" yaml:"timeout,omitempty" toml:"timeout,omitempty" tc:"link handle timeout"`

	LinkMode   uint8  `json:"linkMode" yaml:"linkMode" toml:"linkMode" tc:"work link servant mode"`
	ServantBin string `json:"servantBin,omitempty" yaml:"servantBin,omitempty" toml:"servantBin,omitempty" tc:"optional executable path for subprocess servant"`

	Identity  *IdentityConfig  `json:"identity,omitempty" yaml:"identity,omitempty" toml:"identity,omitempty" tc:"single authoritative node Ed25519 identity and Cluster CA/CRL trust store"`
	API       *APIConfig       `json:"api,omitempty" yaml:"api,omitempty" toml:"api,omitempty" tc:"optional REST/SSE management API auth & CORS settings"`
	Cluster   *ClusterConfig   `json:"cluster,omitempty" yaml:"cluster,omitempty" toml:"cluster,omitempty" tc:"optional cluster federation membership settings"`
	Admission *AdmissionConfig `json:"admission,omitempty" yaml:"admission,omitempty" toml:"admission,omitempty" tc:"optional peer admission plugin config (blacklist/whitelist/TTL)"`

	Logger *LoggerConfig `json:"logger,omitempty" yaml:"logger,omitempty" toml:"logger,omitempty" tc:"logger configs"`
}

// IdentityConfig defines the single authoritative node identity and trust store shared across
// the cluster control plane, signaling/probe, relay, and data-plane transports.
type IdentityConfig struct {
	KeyPath      string `json:"keyPath,omitempty" yaml:"keyPath,omitempty" toml:"keyPath,omitempty"`
	CertPath     string `json:"certPath,omitempty" yaml:"certPath,omitempty" toml:"certPath,omitempty"`
	CACertPath   string `json:"caCertPath,omitempty" yaml:"caCertPath,omitempty" toml:"caCertPath,omitempty"`
	CAKeyPath    string `json:"caKeyPath,omitempty" yaml:"caKeyPath,omitempty" toml:"caKeyPath,omitempty"`
	CRLPath      string `json:"crlPath,omitempty" yaml:"crlPath,omitempty" toml:"crlPath,omitempty"`
	ClusterToken string `json:"clusterToken,omitempty" yaml:"clusterToken,omitempty" toml:"clusterToken,omitempty"`
}

// EffectiveIdentity returns the node's single authoritative IdentityConfig.
func (mc *ManagerConfig) EffectiveIdentity() *IdentityConfig {
	if mc == nil || mc.Identity == nil {
		return nil
	}
	cp := *mc.Identity
	if cp.KeyPath == "" && cp.CertPath == "" && cp.CACertPath == "" && cp.CAKeyPath == "" && cp.CRLPath == "" && cp.ClusterToken == "" {
		return nil
	}
	return &cp
}

// ServantConfig defines the manager-to-servant launch config.
type ServantConfig struct {
	Id   string `json:"id,omitempty" yaml:"id,omitempty" toml:"id,omitempty"`
	Key  string `json:"key,omitempty" yaml:"key,omitempty" toml:"key,omitempty"`
	Addr string `json:"addr,omitempty" yaml:"addr,omitempty" toml:"addr,omitempty"`
	Dir  string `json:"dir,omitempty" yaml:"dir,omitempty" toml:"dir,omitempty"`

	OtherCfg *ServiceConfig `json:"otherCfg,omitempty" yaml:"otherCfg,omitempty" toml:"otherCfg,omitempty"`
}

// ServiceConfig defines a runnable Nexxara data-plane service instance.
// All engines (xray, forward, proxy) share the same top-level pipeline schema:
//   - transports: optional instance-local Nexxara transport backends (nxrpc / ssh)
//   - inbounds:   mandatory inbound entrypoints (validated per engine)
//   - outbounds:  mandatory outbound handlers (validated per engine)
//   - routing:    optional routing table (defaultOutbound + rules; validated per engine)
//   - logger:     optional per-instance structured logging & ring buffer
//
// Engine-specific Xray-core extras (dns, policy, fakedns, log, stats, api, etc.) live under
// the optional `xray:` map or an external `xrayFile:` (.json/.yaml/.toml).
type ServiceConfig struct {
	ConfigTag `json:"_nexxara,omitempty" yaml:"_nexxara,omitempty" toml:"_nexxara,omitempty" tag:"service"`

	Enable     bool                         `json:"enable,omitempty" yaml:"enable,omitempty" toml:"enable,omitempty" tc:"service enable"`
	InstanceID string                       `json:"instanceId,omitempty" yaml:"instanceId,omitempty" toml:"instanceId,omitempty" tc:"optional instance identifier"`
	Engine     string                       `json:"engine,omitempty" yaml:"engine,omitempty" toml:"engine,omitempty" tc:"runtime engine [xray|forward|proxy]"`
	Transports []XrayTransportBackendConfig `json:"transports,omitempty" yaml:"transports,omitempty" toml:"transports,omitempty" tc:"nexxara transport backends"`
	Inbounds   []map[string]any             `json:"inbounds,omitempty" yaml:"inbounds,omitempty" toml:"inbounds,omitempty" tc:"service inbounds (validated per engine)"`
	Outbounds  []map[string]any             `json:"outbounds,omitempty" yaml:"outbounds,omitempty" toml:"outbounds,omitempty" tc:"service outbounds (validated per engine)"`
	Routing    map[string]any               `json:"routing,omitempty" yaml:"routing,omitempty" toml:"routing,omitempty" tc:"service routing (defaultOutbound + rules; validated per engine)"`
	XrayFile   string                       `json:"xrayFile,omitempty" yaml:"xrayFile,omitempty" toml:"xrayFile,omitempty" tc:"external native xray config file (.json/.yaml/.toml)"`
	Xray       map[string]any               `json:"xray,omitempty" yaml:"xray,omitempty" toml:"xray,omitempty" tc:"optional xray-core engine extensions (log, dns, policy, fakedns, stats, api, etc.)"`
	Logger     *LoggerConfig                `json:"logger,omitempty" yaml:"logger,omitempty" toml:"logger,omitempty" tc:"logger configs"`

	Url *string `json:"url,omitempty" yaml:"url,omitempty" toml:"url,omitempty" tc:"url config body"`
}

// NetworkConfig defines a transport and optional TLS settings.
type NetworkConfig struct {
	Network string `json:"network" yaml:"network" toml:"network" tc:"network type [tcp quic tls http https ws wss]"`

	// base
	Address string `json:"address,omitempty" yaml:"address,omitempty" toml:"address,omitempty" tc:"tcp or quic address"`

	TLS *TLSConfig `json:"tls,omitempty" yaml:"tls,omitempty" toml:"tls,omitempty" tc:"tls configs"`
}

// TLSConfig defines TLS material for one network config.
type TLSConfig struct {
	CertFile           string `json:"certFile,omitempty" yaml:"certFile,omitempty"  toml:"certFile,omitempty" tc:"cert file path"`                                         //comment:"cert file path"
	KeyFile            string `json:"keyFile,omitempty" yaml:"keyFile,omitempty" toml:"keyFile,omitempty" tc:"key file path"`                                              //comment:"key file path"
	CertRaw            string `json:"certRaw,omitempty" yaml:"certRaw,omitempty" toml:"certRaw,omitempty" tc:"raw cert"`                                                   //comment:"raw cert"
	KeyRaw             string `json:"keyRaw,omitempty" yaml:"keyRaw,omitempty" toml:"keyRaw,omitempty" tc:"raw key"`                                                       //comment:"raw key"
	InsecureSkipVerify bool   `json:"insecureSkipVerify,omitempty" yaml:"insecureSkipVerify,omitempty" toml:"insecureSkipVerify,omitempty" tc:"cert insecure skip verify"` //comment:"cert insecure skip verify"
}

// CryptoConfig defines one named crypto entry.
type CryptoConfig struct {
	Name     string   `json:"name,omitempty" yaml:"name,omitempty" toml:"name,omitempty" tc:"crypto name"`
	Crypto   string   `json:"crypto" yaml:"crypto" toml:"crypto" tc:"crypto type"`
	KeyPaths []string `json:"keyPaths,omitempty" yaml:"keyPaths,omitempty" toml:"keyPaths,omitempty" tc:"crypto key path [cert key] or [key]"`
	KeyRaws  []string `json:"keyRaws,omitempty" yaml:"keyRaws,omitempty" toml:"keyRaws,omitempty" tc:"crypto key raw [cert key] or [key]"`
	Priority int8     `json:"priority,omitempty" yaml:"priority,omitempty" toml:"priority,omitempty" tc:"crypto priority"`
}

// LoggerConfig defines logger behavior for runtime components.
type LoggerConfig struct {
	Clear       bool   `json:"clear,omitempty" yaml:"clear,omitempty"  toml:"clear,omitempty" tc:"clear old log"`            //clear old log
	LogLevel    string `json:"logLevel,omitempty" yaml:"logLevel,omitempty" toml:"logLevel,omitempty" tc:"log level"`        //log level
	Format      string `json:"format,omitempty" yaml:"format,omitempty" toml:"format,omitempty" tc:"log format [text|json]"` //log format
	NeedStack   bool   `json:"needStack,omitempty" yaml:"needStack,omitempty" toml:"needStack,omitempty" tc:"log stack"`     //log stack
	NeedColor   bool   `json:"needColor,omitempty" yaml:"needColor,omitempty" toml:"needColor,omitempty" tc:"log color"`     //log color
	LogFile     string `json:"logFile,omitempty" yaml:"logFile,omitempty" toml:"logFile,omitempty" tc:"log file"`            //log file
	MaxSizeMB   int    `json:"maxSizeMb,omitempty" yaml:"maxSizeMb,omitempty" toml:"maxSizeMb,omitempty" tc:"max log file size in MB before rotation"`
	MaxBackups  int    `json:"maxBackups,omitempty" yaml:"maxBackups,omitempty" toml:"maxBackups,omitempty" tc:"max rotated backup files to retain"`
	BufferLines int    `json:"bufferLines,omitempty" yaml:"bufferLines,omitempty" toml:"bufferLines,omitempty" tc:"in-memory structured log ring buffer size"`
}

// ConfigTag marks the expected config kind during load and save operations.
type ConfigTag string

const (
	CfgTypeJson = `json`
	CfgTypeYaml = `yaml`
	CfgTypeToml = `toml`
)
