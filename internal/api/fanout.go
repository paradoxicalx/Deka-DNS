package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/store"
)

// UnreachablePeer captures a peer that failed to answer during cluster fan-out.
type UnreachablePeer struct {
	NodeID        string `json:"node_id"`
	Name          string `json:"name"`
	AdvertiseAddr string `json:"advertise_addr"`
	Error         string `json:"error"`
}

// ClusterOverview aggregates node info from all reachable peers alongside unreachable peer errors.
type ClusterOverview struct {
	ClusterID   string            `json:"cluster_id"`
	TotalNodes  int               `json:"total_nodes"`
	OnlineNodes int               `json:"online_nodes"`
	Nodes       []LocalInfo       `json:"nodes"`
	Unreachable []UnreachablePeer `json:"unreachable"`
}

func (s *Server) handleClusterOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(ctx)

	type peerResult struct {
		info        LocalInfo
		unreachable *UnreachablePeer
	}

	results := make([]peerResult, len(peers))
	var wg sync.WaitGroup
	for i, peer := range peers {
		wg.Add(1)
		go func(idx int, p store.Peer) {
			defer wg.Done()
			peerCtx, cancel := context.WithTimeout(ctx, s.peerTimeout())
			defer cancel()

			info, fetchErr := s.fetchPeerLocalInfo(peerCtx, p, claims)
			if fetchErr != nil {
				results[idx] = peerResult{
					unreachable: &UnreachablePeer{
						NodeID:        p.NodeID,
						Name:          p.Name,
						AdvertiseAddr: p.AdvertiseAddr,
						Error:         fetchErr.Error(),
					},
				}
				return
			}
			results[idx] = peerResult{info: info}
		}(i, peer)
	}
	wg.Wait()

	ov := ClusterOverview{
		ClusterID:   s.mgr.ClusterID(),
		TotalNodes:  len(peers),
		Nodes:       make([]LocalInfo, 0, len(peers)),
		Unreachable: make([]UnreachablePeer, 0),
	}
	for _, res := range results {
		if res.unreachable != nil {
			ov.Unreachable = append(ov.Unreachable, *res.unreachable)
		} else {
			ov.Nodes = append(ov.Nodes, res.info)
		}
	}
	sort.Slice(ov.Nodes, func(i, j int) bool { return ov.Nodes[i].NodeID < ov.Nodes[j].NodeID })
	sort.Slice(ov.Unreachable, func(i, j int) bool { return ov.Unreachable[i].NodeID < ov.Unreachable[j].NodeID })
	ov.OnlineNodes = len(ov.Nodes)

	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) fetchPeerLocalInfo(ctx context.Context, peer store.Peer, claims auth.Claims) (LocalInfo, error) {
	if peer.NodeID == s.mgr.SelfID() {
		return s.localInfo(ctx)
	}

	host := cleanPeerHost(peer.AdvertiseAddr)
	if host == "" {
		return LocalInfo{}, fmt.Errorf("peer %q has empty advertise_addr", peer.NodeID)
	}

	tr, err := s.peerTransport(peer.NodeID)
	if err != nil {
		return LocalInfo{}, err
	}

	endpoint := "https://" + host + "/api/v1/local/info"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return LocalInfo{}, err
	}
	auth.SignActorHeaders(req.Header, s.tm.Secret(), claims, time.Now())

	client := &http.Client{
		Transport: tr,
		Timeout:   s.peerTimeout(),
	}
	resp, err := client.Do(req)
	if err != nil {
		return LocalInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return LocalInfo{}, fmt.Errorf("peer returned status %d: %s", resp.StatusCode, string(errBody))
	}

	var info LocalInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return LocalInfo{}, fmt.Errorf("decode peer info: %w", err)
	}
	return info, nil
}
