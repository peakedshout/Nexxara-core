package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func handleClusterAPI(h kernel.HostContext, w http.ResponseWriter, r *http.Request, tail string) {
	drv := ActiveDriver(h)
	if drv == nil {
		if tail == "/status" && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, model.ClusterStatusView{Enabled: false})
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "CLUSTER_DISABLED", "cluster extension is not enabled in manager config")
		return
	}

	switch {
	case (tail == "" || tail == "/status") && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, drv.Status())

	case tail == "/config" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, drv.ConfigView())

	case tail == "/config" && r.Method == http.MethodPut:
		var body model.ClusterRuntimeConfig
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
			return
		}
		view, err := drv.UpdateRuntimeConfig(body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "CLUSTER_CONFIG_INVALID", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, view)

	case tail == "/config" && r.Method == http.MethodPatch:
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
			return
		}
		view, err := drv.PatchRuntimeConfig(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "CLUSTER_CONFIG_INVALID", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, view)

	case tail == "/config/reload" && r.Method == http.MethodPost:
		view, err := drv.ReloadRuntimeConfig()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "CLUSTER_CONFIG_RELOAD_FAILED", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, view)

	case tail == "/nat/probe" && r.Method == http.MethodPost:
		res, err := drv.ProbeNAT(r.Context())
		if err != nil {
			status := http.StatusBadGateway
			code := "NAT_PROBE_FAILED"
			if errors.Is(err, ErrSignalDisabled) {
				status = http.StatusServiceUnavailable
				code = "SIGNAL_UNAVAILABLE"
			}
			writeErr(w, status, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)

	case tail == "/nodes" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, drv.Nodes())

	case tail == "/selectors" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"selectors": ListRouteSelectors()})

	case tail == "/grant" && r.Method == http.MethodGet:
		g := drv.ActiveGrant()
		if g == nil {
			writeErr(w, http.StatusNotFound, "GRANT_NOT_AVAILABLE", "no active leaf capability grant")
			return
		}
		writeJSON(w, http.StatusOK, g)

	case tail == "/policy" && r.Method == http.MethodGet:
		pol, err := drv.Policy()
		if err != nil {
			status := http.StatusForbidden
			code := "POLICY_READ_DENIED"
			if !errors.Is(err, ErrPolicyReadDenied) {
				status = http.StatusInternalServerError
				code = "POLICY_READ_FAILED"
			}
			writeErr(w, status, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, pol)

	case tail == "/policy" && r.Method == http.MethodPut:
		var body struct {
			ACLs []model.ClusterACLRule `json:"acls"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
			return
		}
		if err := drv.SetACLs(body.ACLs); err != nil {
			writeErr(w, http.StatusForbidden, "POLICY_UPDATE_DENIED", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policyVersion": drv.Status().PolicyVersion})

	case tail == "/leaves" && r.Method == http.MethodGet:
		leaves, err := drv.Leaves()
		if err != nil {
			status := http.StatusForbidden
			code := "LEAF_ADMIN_DENIED"
			if !errors.Is(err, ErrLeafAdminDenied) {
				status = http.StatusInternalServerError
				code = "LEAF_LIST_FAILED"
			}
			writeErr(w, status, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, leaves)

	case strings.HasPrefix(tail, "/leaves/"):
		handleClusterLeafAction(drv, w, r, strings.TrimPrefix(tail, "/leaves/"))

	case tail == "/resolve" && r.Method == http.MethodGet:
		target := strings.TrimSpace(r.URL.Query().Get("target"))
		selector := strings.TrimSpace(r.URL.Query().Get("selector"))
		wantDetail := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("detail")), "true") ||
			strings.TrimSpace(r.URL.Query().Get("detail")) == "1"
		if wantDetail {
			detail, err := drv.ResolveDetail(target, selector)
			if err != nil {
				writeErr(w, http.StatusNotFound, "TARGET_NOT_FOUND", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, detail)
			return
		}
		rec, err := drv.ResolveTarget(target, selector)
		if err != nil {
			writeErr(w, http.StatusNotFound, "TARGET_NOT_FOUND", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rec)

	case tail == "/leave" && r.Method == http.MethodPost:
		if err := drv.Leave(r.Context()); err != nil {
			writeErr(w, http.StatusInternalServerError, "CLUSTER_LEAVE_FAILED", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "peerId": drv.LocalPeerID()})

	case tail == "/invites" && r.Method == http.MethodPost:
		var req model.ClusterInviteRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
			return
		}
		inv, err := drv.CreateInvite(req)
		if err != nil {
			status := http.StatusBadRequest
			code := "INVITE_CREATE_FAILED"
			if errors.Is(err, ErrEnrollDisabled) {
				status = http.StatusForbidden
				code = "ENROLL_DISABLED"
			}
			writeErr(w, status, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, inv)

	case tail == "/invites" && r.Method == http.MethodGet:
		invs, err := drv.ListInvites()
		if err != nil {
			status := http.StatusInternalServerError
			code := "INVITE_LIST_FAILED"
			if errors.Is(err, ErrEnrollDisabled) {
				status = http.StatusForbidden
				code = "ENROLL_DISABLED"
			}
			writeErr(w, status, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, invs)

	case strings.HasPrefix(tail, "/invites/") && r.Method == http.MethodDelete:
		tokenID := strings.TrimSpace(strings.TrimPrefix(tail, "/invites/"))
		revoked, err := drv.RevokeInvite(tokenID)
		if err != nil {
			status := http.StatusInternalServerError
			code := "INVITE_REVOKE_FAILED"
			if errors.Is(err, ErrEnrollDisabled) {
				status = http.StatusForbidden
				code = "ENROLL_DISABLED"
			}
			writeErr(w, status, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tokenId": tokenID, "revoked": revoked})

	case strings.HasPrefix(tail, "/nodes/"):
		rest := strings.TrimPrefix(tail, "/nodes/")
		// Tier 2 Step-Up Auth / Tier 3 Admin CA proxy:
		// ANY /api/v1/cluster/nodes/{peerId}/proxy/{subpath...}
		// Check /proxy/ BEFORE /summary so proxied ".../summary" endpoints are never shadowed.
		if idx := strings.Index(rest, "/proxy/"); idx > 0 {
			peerID := rest[:idx]
			subpath := rest[idx+len("/proxy"):]
			body, err := io.ReadAll(io.LimitReader(r.Body, (4<<20)+1))
			if err != nil {
				writeErr(w, http.StatusBadRequest, "READ_BODY_FAILED", err.Error())
				return
			}
			if len(body) > 4<<20 {
				writeErr(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "cluster proxy request body exceeds 4 MiB limit; use chunked upload")
				return
			}
			fwdHeaders := map[string]string{}
			for _, hdr := range []string{"Content-Type", "Content-Encoding", "X-Expected-SHA256", "X-Geo-Source", "X-Geo-Tags", "X-Target-Authorization", "If-Match", "Accept"} {
				if v := r.Header.Get(hdr); v != "" {
					fwdHeaders[hdr] = v
				}
			}
			resp, err := drv.ProxyHTTP(r.Context(), peerID, r.Method, subpath, r.URL.RawQuery, fwdHeaders, body)
			if err != nil {
				writeErr(w, http.StatusBadGateway, "CLUSTER_PROXY_FAILED", err.Error())
				return
			}
			for _, hdr := range []string{"Content-Type", "ETag", "X-Config-Path", "Cache-Control"} {
				if v := resp.Headers[hdr]; v != "" {
					w.Header().Set(hdr, v)
				}
			}
			if w.Header().Get("Content-Type") == "" {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
			}
			w.WriteHeader(resp.Status)
			_, _ = w.Write(resp.Body)
			return
		}

		if strings.HasSuffix(rest, "/summary") && r.Method == http.MethodGet {
			peerID := strings.TrimSuffix(rest, "/summary")
			if peerID != "" && !strings.Contains(peerID, "/") {
				sum, err := drv.QueryNodeSummary(r.Context(), peerID)
				if err != nil {
					status := http.StatusBadGateway
					code := "CLUSTER_QUERY_FAILED"
					if strings.Contains(err.Error(), "VISIBILITY_DENIED") {
						status = http.StatusForbidden
						code = "VISIBILITY_DENIED"
					}
					writeErr(w, status, code, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, sum)
				return
			}
		}

		if r.Method == http.MethodGet {
			for _, n := range drv.Nodes() {
				if n.PeerID == rest || n.NodeName == rest {
					writeJSON(w, http.StatusOK, n)
					return
				}
			}
			writeErr(w, http.StatusNotFound, "NODE_NOT_FOUND", "cluster peer not found: "+rest)
			return
		}
		writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "unsupported method on cluster peer")

	default:
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "unknown cluster endpoint")
	}
}

func contributeClusterGraph(h kernel.HostContext, doc *model.GraphDocument) {
	drv := ActiveDriver(h)
	if drv == nil || doc == nil {
		return
	}
	existing := make(map[string]bool, len(doc.Nodes))
	for _, n := range doc.Nodes {
		existing[n.ID] = true
	}

	selfID := drv.LocalPeerID()
	for _, n := range drv.Nodes() {
		nodeID := "cluster:" + n.PeerID
		if existing[nodeID] {
			continue
		}
		kind := "cluster_member"
		switch {
		case n.Tier == model.ClusterTierSeed:
			kind = "cluster_seed"
		case n.Tier == model.ClusterTierLeaf:
			kind = "cluster_leaf"
		case hasStrFold(n.Infra, model.ClusterInfraSignal) || hasStrFold(n.Infra, model.ClusterInfraRelay):
			kind = "cluster_infra"
		}
		label := n.NodeName
		if label == "" {
			label = n.PeerID
		}
		doc.Nodes = append(doc.Nodes, model.GraphNode{
			ID:     nodeID,
			Kind:   kind,
			Label:  label,
			Status: string(n.State),
			Spec: map[string]any{
				"peerId":        n.PeerID,
				"tier":          string(n.Tier),
				"infra":         n.Infra,
				"exports":       n.Exports,
				"tags":          n.Tags,
				"features":      n.Features,
				"reachability":  n.Reachability,
				"visibility":    n.Visibility,
				"viaReverseRpc": n.ViaReverseRPC,
				"isSelf":        n.IsSelf,
			},
			Metrics: map[string]any{
				"rttMs": n.RTTMs,
			},
		})
		if !n.IsSelf && selfID != "" {
			doc.Edges = append(doc.Edges, model.GraphEdge{
				ID:     "cluster-edge:" + selfID + "->" + n.PeerID,
				Source: "cluster:" + selfID,
				Target: nodeID,
				Kind:   "federation",
				Label:  string(n.State),
				Metrics: map[string]any{
					"rttMs":         n.RTTMs,
					"viaReverseRpc": n.ViaReverseRPC,
				},
			})
		}
	}

	if doc.IncludeLeaves {
		if leaves, err := drv.Leaves(); err == nil {
			for _, lf := range leaves {
				nodeID := "cluster:" + lf.PeerID
				if existing[nodeID] {
					continue
				}
				existing[nodeID] = true
				label := lf.NodeName
				if label == "" {
					label = lf.PeerID
				}
				spec := map[string]any{
					"peerId":            lf.PeerID,
					"tier":              string(model.ClusterTierLeaf),
					"tags":              lf.Tags,
					"viaReverseRpc":     lf.ViaReverseRPC,
					"policyVersion":     lf.PolicyVersion,
					"quota":             lf.Quota,
					"authorizedExports": lf.AuthorizedExports,
					"tempExports":       lf.TempExports,
				}
				if !lf.GrantExpiresAt.IsZero() {
					spec["grantExpiresAt"] = lf.GrantExpiresAt
				}
				doc.Nodes = append(doc.Nodes, model.GraphNode{
					ID:     nodeID,
					Kind:   "cluster_leaf",
					Label:  label,
					Status: string(model.ClusterNodeOnline),
					Spec:   spec,
				})
				if selfID != "" {
					doc.Edges = append(doc.Edges, model.GraphEdge{
						ID:     "cluster-leaf-edge:" + lf.PeerID + "->" + selfID,
						Source: nodeID,
						Target: "cluster:" + selfID,
						Kind:   "leaf_attach",
						Label:  "leaf",
						Metrics: map[string]any{
							"viaReverseRpc": lf.ViaReverseRPC,
						},
					})
				}
			}
		}
	}
}

func handleClusterLeafAction(drv Driver, w http.ResponseWriter, r *http.Request, rest string) {
	if r.Method != http.MethodDelete {
		writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "unsupported method on cluster leaf")
		return
	}
	peerID := strings.TrimSpace(rest)
	if peerID == "" || strings.Contains(peerID, "/") {
		writeErr(w, http.StatusBadRequest, "INVALID_PEER_ID", "invalid leaf peerId")
		return
	}
	disconnected, err := drv.KickLeaf(peerID)
	if err != nil {
		status := http.StatusForbidden
		code := "LEAF_ADMIN_DENIED"
		if errors.Is(err, ErrLeafNotFound) {
			status = http.StatusNotFound
			code = "LEAF_NOT_FOUND"
		} else if !errors.Is(err, ErrLeafAdminDenied) {
			status = http.StatusInternalServerError
			code = "LEAF_KICK_FAILED"
		}
		writeErr(w, status, code, err.Error())
		return
	}
	if !disconnected {
		writeErr(w, http.StatusNotFound, "LEAF_NOT_FOUND", "leaf peer is not currently attached: "+peerID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"peerId":       peerID,
		"disconnected": true,
	})
}

func renderClusterMetrics(h kernel.HostContext) string {
	drv := ActiveDriver(h)
	if drv == nil {
		return ""
	}
	st := drv.Status()
	var b strings.Builder
	b.WriteString("# HELP nexxara_cluster_nodes Number of backbone peers tracked in the cluster directory.\n")
	b.WriteString("# TYPE nexxara_cluster_nodes gauge\n")
	fmt.Fprintf(&b, "nexxara_cluster_nodes{state=\"total\"} %d\n", st.TotalNodes)
	fmt.Fprintf(&b, "nexxara_cluster_nodes{state=\"online\"} %d\n", st.OnlineNodes)
	fmt.Fprintf(&b, "nexxara_cluster_nodes{state=\"absent_seed\"} %d\n", st.AbsentSeeds)
	fmt.Fprintf(&b, "nexxara_cluster_leaf_peers %d\n", st.LeafPeers)
	b.WriteString("# HELP nexxara_cluster_degraded Indicator (1=member lost fresh seed pulse).\n")
	b.WriteString("# TYPE nexxara_cluster_degraded gauge\n")
	degVal := 0
	if st.Degraded {
		degVal = 1
	}
	fmt.Fprintf(&b, "nexxara_cluster_degraded %d\n", degVal)
	b.WriteString("# HELP nexxara_cluster_partitioned Indicator (1=partition detected with absent seeds).\n")
	b.WriteString("# TYPE nexxara_cluster_partitioned gauge\n")
	partVal := 0
	if st.Partitioned {
		partVal = 1
	}
	fmt.Fprintf(&b, "nexxara_cluster_partitioned %d\n", partVal)
	b.WriteString("# HELP nexxara_cluster_reverse_peers Number of outbound_only peers attached via nxrpc ReverseRpc.\n")
	b.WriteString("# TYPE nexxara_cluster_reverse_peers gauge\n")
	fmt.Fprintf(&b, "nexxara_cluster_reverse_peers %d\n", st.ReversePeers)
	if mProv, ok := drv.(interface {
		DataMetricsSnapshot() ClusterDataMetricsSnapshot
	}); ok {
		dm := mProv.DataMetricsSnapshot()
		b.WriteString("# HELP nexxara_cluster_data_streams_total Cumulative cluster data streams established by transport path.\n")
		b.WriteString("# TYPE nexxara_cluster_data_streams_total counter\n")
		fmt.Fprintf(&b, "nexxara_cluster_data_streams_total{path=\"direct\"} %d\n", dm.DirectStreams)
		fmt.Fprintf(&b, "nexxara_cluster_data_streams_total{path=\"p2p\"} %d\n", dm.P2PStreams)
		fmt.Fprintf(&b, "nexxara_cluster_data_streams_total{path=\"relay\"} %d\n", dm.RelayStreams)
		b.WriteString("# HELP nexxara_cluster_punch_attempts_total Cumulative NAT hole-punching attempts by protocol and outcome.\n")
		b.WriteString("# TYPE nexxara_cluster_punch_attempts_total counter\n")
		fmt.Fprintf(&b, "nexxara_cluster_punch_attempts_total{proto=\"udp\",result=\"ok\"} %d\n", dm.PunchOKUDP)
		fmt.Fprintf(&b, "nexxara_cluster_punch_attempts_total{proto=\"udp\",result=\"timeout\"} %d\n", dm.PunchTimeoutUDP)
		fmt.Fprintf(&b, "nexxara_cluster_punch_attempts_total{proto=\"udp\",result=\"symmetric_skip\"} %d\n", dm.PunchSymmetricSkipUDP)
		fmt.Fprintf(&b, "nexxara_cluster_punch_attempts_total{proto=\"tcp\",result=\"ok\"} %d\n", dm.PunchOKTCP)
		fmt.Fprintf(&b, "nexxara_cluster_punch_attempts_total{proto=\"tcp\",result=\"timeout\"} %d\n", dm.PunchTimeoutTCP)
		fmt.Fprintf(&b, "nexxara_cluster_punch_attempts_total{proto=\"tcp\",result=\"symmetric_skip\"} %d\n", dm.PunchSymmetricSkipTCP)
	}
	return b.String()
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, &model.APIError{
		Code:    code,
		Message: msg,
	})
}
