package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

const (
	clusterALPN = "nexxara-cluster/1"

	rpcSync       = "cluster.sync"
	rpcLeave      = "cluster.leave"
	rpcQuery      = "cluster.query"
	rpcProxy      = "cluster.proxy"
	rpcReverse    = "cluster.reverse"
	rpcGrant      = "cluster.grant"
	rpcTempExport = "cluster.temp_export"

	authKeyClusterToken = "cluster_token"
	authKeyPeerID       = "peer_id"
	authKeyTier         = "tier"

	maxBackboneSyncFanout = 16
)

func init() {
	RegisterDriver("federation", func(cfg *model.ClusterConfig, host kernel.HostContext) (Driver, error) {
		return NewFederationDriver(cfg, host)
	})
}

type syncReq struct {
	FromPeerID  string                      `json:"fromPeerId"`
	FromName    string                      `json:"fromName,omitempty"`
	FromTier    model.ClusterTier           `json:"fromTier,omitempty"`
	FromTags    []string                    `json:"fromTags,omitempty"`
	Digest      []RecordDigest              `json:"digest,omitempty"`
	PushRecords []*model.ClusterRouteRecord `json:"pushRecords,omitempty"`
	Policy      *model.ClusterPolicyBundle  `json:"policy,omitempty"`
	CRL         *identity.SignedCRL         `json:"crl,omitempty"`
}

type syncResp struct {
	PeerID        string                        `json:"peerId"`
	ServerTime    time.Time                     `json:"serverTime,omitempty"`
	Records       []*model.ClusterRouteRecord   `json:"records,omitempty"`
	ScopedRecords []*model.ClusterRouteRecord   `json:"scopedRecords,omitempty"`
	Grant         *model.ClusterCapabilityGrant `json:"grant,omitempty"`
	Policy        *model.ClusterPolicyBundle    `json:"policy,omitempty"`
	CRL           *identity.SignedCRL           `json:"crl,omitempty"`
}

type leaveReq struct {
	Record *model.ClusterRouteRecord `json:"record"`
}

type queryReq struct {
	TargetPeerID string `json:"targetPeerId"`
	Forwarded    bool   `json:"forwarded,omitempty"`
}

type proxyReq struct {
	TargetPeerID  string            `json:"targetPeerId"`
	CallerPeerID  string            `json:"callerPeerId,omitempty"`
	CallerCertPEM []byte            `json:"callerCertPem,omitempty"`
	CallerSig     []byte            `json:"callerSig,omitempty"`
	SignedAtUnix  int64             `json:"signedAtUnix,omitempty"`
	Forwarded     bool              `json:"forwarded,omitempty"`
	Method        string            `json:"method"`
	Subpath       string            `json:"subpath"`
	RawQuery      string            `json:"rawQuery,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Body          []byte            `json:"body,omitempty"`
}

type grantReq struct {
	CallerPeerID string                      `json:"callerPeerId"`
	LeafPeerID   string                      `json:"leafPeerId"`
	LeafName     string                      `json:"leafName,omitempty"`
	LeafTags     []string                    `json:"leafTags,omitempty"`
	TempExports  []*model.ClusterRouteRecord `json:"tempExports,omitempty"`
}

type grantResp struct {
	Grant *model.ClusterCapabilityGrant `json:"grant"`
}

type tempExportReq struct {
	LeafPeerID      string                        `json:"leafPeerId"`
	LeafName        string                        `json:"leafName,omitempty"`
	LeafTags        []string                      `json:"leafTags,omitempty"`
	Export          model.ClusterExport           `json:"export,omitempty"`
	Exports         []model.ClusterExport         `json:"exports,omitempty"`
	Replace         bool                          `json:"replace,omitempty"` // replace full temp-export set; empty Exports clears all
	DataEndpoints   []model.ClusterEndpoint       `json:"dataEndpoints,omitempty"`
	TransportPolicy *model.ClusterTransportPolicy `json:"transportPolicy,omitempty"`
	Mux             *model.ClusterMuxLimits       `json:"mux,omitempty"`
}

type leafSessionMeta struct {
	PeerID            string
	NodeName          string
	Tags              []string
	ConnectedAt       time.Time
	LastSeen          time.Time
	PolicyVersion     uint64
	GrantExpiresAt    time.Time
	Quota             string
	AuthorizedExports []string
}

type tempExportEntry struct {
	LeafPeerID string
	Record     *model.ClusterRouteRecord
	ExpiresAt  time.Time
}

// FederationDriver implements the 5-axis, 3-tier (seed / member / leaf) cluster control plane
// over nxrpc + TLS 1.3 mTLS, supporting CRDT backbone auto-heal, Seed-Anchored Liveness,
// leaf CRDT write isolation, policy-driven scoped route views, short-lived seed-signed
// capability grants, Pairwise ACL signaling gates, and proxy-endorsed temporary leaf exports.
type FederationDriver struct {
	cfg  *model.ClusterConfig
	host kernel.HostContext

	rtMu       sync.RWMutex
	rtCfg      model.ClusterRuntimeConfig
	rtWarnings []string

	id           *identity.Identity
	trustStore   *identity.TrustStore
	unsubCRL     func()
	caCert       *x509.Certificate
	caSigner     *identity.ClusterCA
	certPEM      []byte
	clusterToken string
	routes       *RouteTable
	epoch        int64
	seq          atomic.Uint64
	left         atomic.Bool
	started      time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once

	lnMu         sync.RWMutex
	ln           net.Listener
	extraClosers []io.Closer
	controlAddr  string
	controlAddrs []string
	auxProbeURLs []string
	relayURLs    []string
	rpcSrv       *nxrpc.Server

	pool        *peerSessionPool
	relay       *relayBridge
	dataBus     *clusterDataBus
	punchBroker *punchBroker
	enroll      *enrollManager

	liveMu            sync.RWMutex
	liveExports       map[string]model.ClusterExport
	manualTempExports map[string]model.ClusterExport

	natHintsMu    sync.RWMutex
	peerNATHints  map[string]map[string]string
	localNATHints map[string]string
	localNATType  string

	dataMetrics clusterDataMetrics

	sessionHandlerMu       sync.RWMutex
	incomingSessionHandler IncomingSessionHandler

	dataHandlerMu   sync.RWMutex
	dataConnHandler DataConnHandler

	revMu        sync.RWMutex
	reversePeers map[string][]*reversePeerSlot

	claimsMu         sync.RWMutex
	peerClaims       map[string]*identity.NodeCertClaims
	verifiedSeedKeys map[string]ed25519.PublicKey

	policyMu sync.RWMutex
	policy   *model.ClusterPolicyBundle

	grantMu         sync.RWMutex
	activeGrant     *model.ClusterCapabilityGrant
	grantReceivedAt time.Time
	grantTTL        time.Duration

	leafMu      sync.RWMutex
	leafPeers   map[string]*leafSessionMeta
	tempExports map[string]*tempExportEntry

	replayMu      sync.Mutex
	seenOffers    map[string]time.Time   // sessionID -> expiry for offer anti-replay
	seenAdminSigs map[[32]byte]time.Time // sha256(CallerSig) -> expiry for Tier-3 Admin CA anti-replay
	seenKicks     map[string]time.Time   // nonce -> expiry for Seed kick notice anti-replay

	kickMu          sync.RWMutex
	seedKickedPeers map[string]map[string]seedKickRecord // targetPeerID -> issuerPeerID -> active kick quarantine

	clockMu           sync.RWMutex
	peerClockOffsets  map[string]time.Duration // issuerPeerID -> estimated (remoteTime - localTime)
	lastClockSkewWarn map[string]time.Time

	degraded             atomic.Bool
	lastLeafAnchorOK     atomic.Int64 // unix nanos of last fresh Seed sync/attach on leaf tier
	leafTempSyncMu       sync.Mutex
	leafTempSynced       atomic.Bool
	leafTempDeniedLogged atomic.Bool
	leafTempSyncRunning  atomic.Bool
	leafTempSyncPending  atomic.Bool
	failbackProbeRunning atomic.Bool
	reverseStarted       [maxReverseLinkSlots]atomic.Bool
	reverseSlotMu        sync.Mutex
	reverseCancel        [maxReverseLinkSlots]context.CancelFunc

	syncLogMu    sync.Mutex
	lastSeedWarn map[string]time.Time
	leafSyncDown bool
	lastLeafWarn time.Time

	// Partition test hook / runtime ACL for testing or policy enforcement.
	dialFilterMu sync.RWMutex
	dialFilter   func(addr string) error
}

// NewFederationDriver creates a configured cluster driver enforcing tier and infra invariants.
func NewFederationDriver(cfg *model.ClusterConfig, host kernel.HostContext) (*FederationDriver, error) {
	if cfg == nil {
		return nil, fmt.Errorf("ext/cluster: nil config")
	}
	baseDir := ""
	if host != nil {
		baseDir = host.LocalDir()
	}
	resolveOpt := func(p string) (string, error) {
		if p == "" || baseDir == "" {
			return p, nil
		}
		return model.ResolvePathInWorkspace(baseDir, p)
	}

	var (
		id     *identity.Identity
		ts     *identity.TrustStore
		caCert *x509.Certificate
		crl    *identity.SignedCRL
		err    error
	)
	idCfg := cfg.Identity
	if host != nil && host.TrustStore() != nil && idCfg == nil {
		ts = host.TrustStore()
		id = ts.Identity()
		caCert = ts.CACert()
		crl = ts.CRL()
	} else {
		if host != nil && host.TrustStore() != nil {
			ts = host.TrustStore()
		}
		if idCfg != nil && idCfg.KeyPath != "" {
			kp, kerr := resolveOpt(idCfg.KeyPath)
			if kerr != nil {
				return nil, fmt.Errorf("ext/cluster: identity.keyPath: %w", kerr)
			}
			id, err = identity.LoadOrCreate(kp)
		} else if ts != nil {
			id = ts.Identity()
		} else {
			id, err = identity.Generate()
		}
		if err != nil {
			return nil, fmt.Errorf("ext/cluster: identity: %w", err)
		}
		if idCfg != nil && (idCfg.CertPath != "" || idCfg.CACertPath != "" || idCfg.CRLPath != "") {
			certP, rerr := resolveOpt(idCfg.CertPath)
			if rerr != nil {
				return nil, fmt.Errorf("ext/cluster: identity.certPath: %w", rerr)
			}
			caP, rerr := resolveOpt(idCfg.CACertPath)
			if rerr != nil {
				return nil, fmt.Errorf("ext/cluster: identity.caCertPath: %w", rerr)
			}
			crlP, rerr := resolveOpt(idCfg.CRLPath)
			if rerr != nil {
				return nil, fmt.Errorf("ext/cluster: identity.crlPath: %w", rerr)
			}
			if err := id.AttachClusterCertFiles(certP, caP, crlP); err != nil {
				return nil, fmt.Errorf("ext/cluster: cluster PKI: %w", err)
			}
			caCert = id.CACert
			crl = id.CRL
		} else if ts != nil {
			caCert = ts.CACert()
			crl = ts.CRL()
		}
	}

	cp := *cfg
	if cp.ClusterName == "" {
		cp.ClusterName = "default"
	}
	if cp.NodeName == "" {
		cp.NodeName = id.PeerID[:min(12, len(id.PeerID))]
	}
	// Authoritative CA certificate tier overrides local config when present.
	rawTier := string(cp.Tier)
	if id.Claims != nil && id.Claims.Tier != "" {
		rawTier = id.Claims.Tier
	}
	normTier, err := identity.NormalizeTier(rawTier)
	if err != nil {
		return nil, fmt.Errorf("ext/cluster: %w", err)
	}
	cp.Tier = model.ClusterTier(normTier)
	if cp.Tier == model.ClusterTierLeaf {
		cp.Listen = nil
		cp.Capabilities = nil
	}

	rtCfg, err := loadInitialRuntimeConfig(baseDir, &cp)
	if err != nil {
		return nil, err
	}
	rtWarnings := computeRuntimeWarnings(rtCfg)
	for _, w := range rtWarnings {
		slog.Warn("cluster runtime config warning at startup",
			"component", "cluster",
			"cluster", cp.ClusterName,
			"nodeName", cp.NodeName,
			"warning", w,
		)
	}
	if caCert != nil && rtCfg.Hop != nil && rtCfg.Hop.Enable {
		if id == nil || id.Claims == nil || !id.Claims.HasInfra(model.ClusterInfraHop) {
			rtCfg.Hop = &model.ClusterHopCapabilityConfig{Enable: false}
			warnMsg := fmt.Sprintf(
				"runtime/cluster.yaml requested hop.enable=true, but node CA certificate (PeerID %s) does not authorize infra %q; hop has been safely clamped to disabled at startup. Re-sign the node certificate with --infra hop or set hop.enable: false in runtime/cluster.yaml.",
				id.PeerID, model.ClusterInfraHop,
			)
			rtWarnings = append(rtWarnings, warnMsg)
			slog.Warn("cluster runtime hop capability clamped at startup (not authorized by CA cert)",
				"component", "cluster",
				"cluster", cp.ClusterName,
				"nodeName", cp.NodeName,
				"peerId", id.PeerID,
				"warning", warnMsg,
			)
		}
	}

	var clusterToken string
	if idCfg != nil && idCfg.ClusterToken != "" {
		clusterToken = idCfg.ClusterToken
	} else if ts != nil {
		clusterToken = ts.ClusterToken()
	}

	var caSigner *identity.ClusterCA
	if cp.Tier == model.ClusterTierSeed {
		caSigner, err = loadSeedCASigner(&cp, host, resolveOpt)
		if err != nil {
			return nil, err
		}
	}

	f := &FederationDriver{
		cfg:               &cp,
		host:              host,
		rtCfg:             rtCfg,
		rtWarnings:        rtWarnings,
		id:                id,
		trustStore:        ts,
		caCert:            caCert,
		caSigner:          caSigner,
		certPEM:           append([]byte(nil), id.CertPEM...),
		clusterToken:      clusterToken,
		routes:            NewRouteTable(id.PeerID, caCert, crl),
		epoch:             time.Now().UTC().UnixNano(),
		started:           time.Now().UTC(),
		reversePeers:      make(map[string][]*reversePeerSlot),
		peerClaims:        make(map[string]*identity.NodeCertClaims),
		verifiedSeedKeys:  make(map[string]ed25519.PublicKey),
		leafPeers:         make(map[string]*leafSessionMeta),
		tempExports:       make(map[string]*tempExportEntry),
		peerNATHints:      make(map[string]map[string]string),
		localNATHints:     make(map[string]string),
		liveExports:       make(map[string]model.ClusterExport),
		seenOffers:        make(map[string]time.Time),
		seenAdminSigs:     make(map[[32]byte]time.Time),
		seenKicks:         make(map[string]time.Time),
		seedKickedPeers:   make(map[string]map[string]seedKickRecord),
		peerClockOffsets:  make(map[string]time.Duration),
		lastClockSkewWarn: make(map[string]time.Time),
		punchBroker:       newPunchBroker(),
		enroll:            newEnrollManager(),
		lastSeedWarn:      make(map[string]time.Time),
	}
	f.pool = newPeerSessionPool(f)
	f.dataBus = newClusterDataBus(f)
	f.SetDataConnHandler(f.dataBus.handleIncomingDataConn)
	f.SetIncomingSessionHandler(f.dataBus.handleIncomingOffer)
	if f.hasRelayCapability() {
		maxSess, maxBps, _ := f.currentRelayRuntime()
		f.relay = newRelayBridge(f, maxSess, maxBps)
	}
	if ts != nil {
		f.unsubCRL = ts.OnCRLUpdate(func(next *identity.SignedCRL, _ []string) {
			_ = f.ApplyCRL(next)
		})
	}
	if cp.Tier == model.ClusterTierSeed {
		if err := f.initSeedPolicy(rtCfg.ACLs); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// Start launches the multi-protocol ALPN mTLS cluster listeners (TCP/TLS and/or UDP/QUIC),
// publishes self record (backbone only), and starts background sync, ReverseRpc, and liveness loops.
func (f *FederationDriver) Start(ctx context.Context) error {
	f.ctx, f.cancel = context.WithCancel(ctx)
	if f.cfg.Tier == model.ClusterTierLeaf {
		f.lastLeafAnchorOK.Store(time.Now().UnixNano())
	}

	hasListen := len(f.cfg.Listen) > 0
	reach := f.currentReachability()
	if f.cfg.Tier != model.ClusterTierLeaf && hasListen && reach != "outbound_only" {
		if err := f.startRPCServer(); err != nil {
			f.cancel()
			return err
		}
	}

	if f.cfg.Tier != model.ClusterTierLeaf {
		if err := f.refreshSelfRecord(); err != nil {
			_ = f.Close()
			return err
		}
	}

	f.syncWithSeedsOnce(f.ctx, true)
	f.evaluateSeedAnchor(time.Now())

	f.wg.Add(1)
	go f.syncLoop()

	f.ensureReverseRPCLoop()
	slog.Info("cluster federation driver started",
		"component", "cluster",
		"cluster", f.cfg.ClusterName,
		"nodeName", f.cfg.NodeName,
		"peerId", f.id.PeerID,
		"tier", f.cfg.Tier,
		"infra", f.currentInfra(),
		"exports", len(f.currentStaticExports()),
		"reachability", reach,
		"controlAddr", f.ControlAddr(),
		"seeds", len(f.currentSeeds()),
	)
	return nil
}

// Close shuts down the cluster driver cleanly.
func (f *FederationDriver) Close() error {
	f.once.Do(func() {
		if f.cancel != nil {
			f.cancel()
		}
		f.lnMu.Lock()
		ln := f.ln
		srv := f.rpcSrv
		extras := f.extraClosers
		f.ln = nil
		f.rpcSrv = nil
		f.extraClosers = nil
		f.lnMu.Unlock()
		for _, c := range extras {
			_ = c.Close()
		}
		if ln != nil {
			_ = ln.Close()
		}
		if srv != nil {
			_ = srv.Close()
		}
		if f.relay != nil {
			f.relay.closeAll()
		}
		if f.dataBus != nil {
			_ = f.dataBus.Close()
		}
		if f.unsubCRL != nil {
			f.unsubCRL()
		}
		if f.pool != nil {
			f.pool.closeAll()
		}
		f.wg.Wait()
	})
	return nil
}

// Leave broadcasts a signed graceful-leave tombstone (backbone peers) and marks self left.
func (f *FederationDriver) Leave(ctx context.Context) error {
	slog.Info("cluster peer leaving gracefully", "component", "cluster", "cluster", f.cfg.ClusterName, "peerId", f.id.PeerID, "tier", f.cfg.Tier)
	f.left.Store(true)
	if f.cfg.Tier == model.ClusterTierLeaf {
		f.clearLeafTempExports(ctx)
		return nil
	}
	rec, err := f.buildSignedSelfRecord(model.ClusterNodeLeft)
	if err != nil {
		return err
	}
	_, _ = f.routes.Merge(rec, time.Now())
	req := &leaveReq{Record: rec}
	for _, addr := range f.candidateSyncAddrs() {
		dCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = f.callPeerRPC(dCtx, addr, rpcLeave, req, nil)
		cancel()
	}
	return nil
}

// SyncNow triggers an immediate synchronous anti-entropy (or leaf scoped sync) round.
func (f *FederationDriver) SyncNow(ctx context.Context) {
	if f.cfg.Tier != model.ClusterTierLeaf {
		_ = f.refreshSelfRecord()
	}
	f.syncWithSeedsOnce(ctx, true)
	f.evaluateSeedAnchor(time.Now())
}
