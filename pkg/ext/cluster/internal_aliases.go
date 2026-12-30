package cluster

import (
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster/internal/enroll"
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster/internal/framing"
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster/internal/routing"
)

const JoinTokenPrefix = enroll.JoinTokenPrefix

// Public and package-internal re-exports from internal/routing (pure CRDT, selector, ACL, grant, ticket),
// internal/framing (framed JSON, quota pacing, SO_REUSEPORT, QUIC/smux data-plane mux sessions),
// and internal/enroll (join token codec and invite store).
type (
	RecordDigest     = routing.RecordDigest
	RouteTable       = routing.RouteTable
	RouteCandidate   = routing.RouteCandidate
	SelectorContext  = routing.SelectorContext
	RouteSelector    = routing.RouteSelector
	SessionTicket    = routing.SessionTicket
	JoinTokenPayload = enroll.JoinTokenPayload
	EnrollResult     = enroll.EnrollResult

	dataMuxSession = framing.DataMuxSession
	enrollManager  = enroll.Store
)

var (
	ErrTargetNotFound       = routing.ErrTargetNotFound
	ErrNodeRevoked          = routing.ErrNodeRevoked
	ErrLeafCRDTWriteDenied  = routing.ErrLeafCRDTWriteDenied
	ErrLeafLandingDenied    = routing.ErrLeafLandingDenied
	ErrClusterDegraded      = routing.ErrClusterDegraded
	ErrGrantInvalid         = routing.ErrGrantInvalid
	ErrGrantExpired         = routing.ErrGrantExpired
	ErrGrantUnauthorized    = routing.ErrGrantUnauthorized
	ErrPairwiseACLDenied    = routing.ErrPairwiseACLDenied
	ErrTempExportDenied     = routing.ErrTempExportDenied
	ErrHopCapabilityMissing = routing.ErrHopCapabilityMissing
	ErrPolicyReadDenied     = routing.ErrPolicyReadDenied
	ErrLeafAdminDenied      = routing.ErrLeafAdminDenied
	ErrPeerAdmissionDenied  = routing.ErrPeerAdmissionDenied
	ErrLeafNotFound         = routing.ErrLeafNotFound
	ErrTicketInvalid        = routing.ErrTicketInvalid
	ErrTicketExpired        = routing.ErrTicketExpired
	ErrTicketUnauthorized   = routing.ErrTicketUnauthorized
	ErrTicketReplayed       = routing.ErrTicketReplayed

	NewRouteTable             = routing.NewRouteTable
	SignRouteRecord           = routing.SignRouteRecord
	VerifyRouteRecord         = routing.VerifyRouteRecord
	SignPolicyBundle          = routing.SignPolicyBundle
	VerifyPolicyBundle        = routing.VerifyPolicyBundle
	MatchACLForPeer           = routing.MatchACLForPeer
	CheckSignalAllowed        = routing.CheckSignalAllowed
	CheckTempExportAllowed    = routing.CheckTempExportAllowed
	ScopeRecordsForLeaf       = routing.ScopeRecordsForLeaf
	CheckPairwiseDial         = routing.CheckPairwiseDial
	CheckPairwiseDialEndpoint = routing.CheckPairwiseDialEndpoint

	SignCapabilityGrant   = routing.SignCapabilityGrant
	VerifyCapabilityGrant = routing.VerifyCapabilityGrant
	VerifyHopGrant        = routing.VerifyHopGrant
	EncodeGrant           = routing.EncodeGrant
	DecodeGrant           = routing.DecodeGrant

	SignSessionTicket   = routing.SignSessionTicket
	VerifySessionTicket = routing.VerifySessionTicket
	EncodeSessionTicket = routing.EncodeSessionTicket
	DecodeSessionTicket = routing.DecodeSessionTicket

	RegisterRouteSelector = routing.RegisterRouteSelector
	ListRouteSelectors    = routing.ListRouteSelectors
	ParseSelectorSpec     = routing.ParseSelectorSpec

	matchExportForTarget             = routing.MatchExportForTarget
	isWildcardEndpoint               = routing.IsWildcardEndpoint
	concreteEndpointFromExport       = routing.ConcreteEndpointFromExport
	resolveConcreteEndpointForRecord = routing.ResolveConcreteEndpointForRecord
	cloneExports                     = routing.CloneExports
	cloneRouteRecord                 = routing.CloneRouteRecord

	ParseQuotaBytesPerSec  = framing.ParseQuotaBytesPerSec
	effectiveRateLimitBps  = framing.EffectiveRateLimitBps
	newQuotaLimitedConn    = framing.NewQuotaLimitedConn
	writeFramedJSON        = framing.WriteFramedJSON
	readFramedJSON         = framing.ReadFramedJSON
	closeAfterResponse     = framing.CloseAfterResponse
	reusePortSocketControl = framing.ReusePortSocketControl
	newQuicMuxSession      = framing.NewQuicMuxSession
	newSmuxClientSession   = framing.NewSmuxClientSession
	newSmuxServerSession   = framing.NewSmuxServerSession

	ErrEnrollDisabled = enroll.ErrEnrollDisabled
	ErrInviteInvalid  = enroll.ErrInviteInvalid
	EncodeJoinToken   = enroll.EncodeJoinToken
	DecodeJoinToken   = enroll.DecodeJoinToken
	newEnrollManager  = enroll.NewStore
	certSHA256Hex     = enroll.CertSHA256Hex
)
