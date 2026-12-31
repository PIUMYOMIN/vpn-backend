package nodes

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strings"
)

// AgentConfig configures the node agent's HTTP handler.
type AgentConfig struct {
	// Token is the shared secret the backend presents ("Authorization: Bearer ...").
	Token string
	// Interface is only reported by /v1/health.
	Interface string
	// AllowedSubnet limits which client addresses may be added (e.g. 10.0.0.0/24). Even the holder
	// of the token cannot route arbitrary networks to a peer.
	AllowedSubnet *net.IPNet
}

// NewAgentHandler returns the node agent API. wg is the local WireGuard interface.
func NewAgentHandler(wg PeerController, cfg AgentConfig) http.Handler {
	a := &agent{wg: wg, cfg: cfg, tokenHash: sha256.Sum256([]byte(cfg.Token))}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+AgentPathHealth, a.health)
	mux.HandleFunc("GET "+AgentPathPeers, a.list)
	mux.HandleFunc("PUT "+AgentPathPeers, a.add)
	mux.HandleFunc("POST "+AgentPathRemove, a.remove)
	return a.authenticate(mux)
}

type agent struct {
	wg        PeerController
	cfg       AgentConfig
	tokenHash [32]byte
}

func (a *agent) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		gotHash := sha256.Sum256([]byte(got))
		// Compare hashes: constant time and no length leak.
		if got == "" || subtle.ConstantTimeCompare(gotHash[:], a.tokenHash[:]) != 1 {
			agentJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *agent) health(w http.ResponseWriter, _ *http.Request) {
	keys, err := a.wg.ListPeerKeys()
	if err != nil {
		log.Printf("node-agent: list peers: %v", err)
		agentJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "wg_unavailable"})
		return
	}
	agentJSON(w, http.StatusOK, HealthResponse{Status: "ok", Interface: a.cfg.Interface, Peers: len(keys)})
}

func (a *agent) list(w http.ResponseWriter, _ *http.Request) {
	keys, err := a.wg.ListPeerKeys()
	if err != nil {
		log.Printf("node-agent: list peers: %v", err)
		agentJSON(w, http.StatusBadGateway, map[string]string{"error": "wg_error"})
		return
	}
	if keys == nil {
		keys = []string{}
	}
	agentJSON(w, http.StatusOK, PeersResponse{PublicKeys: keys})
}

func (a *agent) add(w http.ResponseWriter, r *http.Request) {
	var req AddPeerRequest
	if !decodeAgentBody(w, r, &req) {
		return
	}
	if !validKey(req.PublicKey, false) || !validKey(req.PresharedKey, true) || !a.allowedIP(req.AllowedIP) {
		agentJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_peer"})
		return
	}
	if err := a.wg.AddPeer(req.PublicKey, req.PresharedKey, req.AllowedIP); err != nil {
		log.Printf("node-agent: add peer: %v", err)
		agentJSON(w, http.StatusBadGateway, map[string]string{"error": "wg_error"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *agent) remove(w http.ResponseWriter, r *http.Request) {
	var req RemovePeerRequest
	if !decodeAgentBody(w, r, &req) {
		return
	}
	if !validKey(req.PublicKey, false) {
		agentJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_peer"})
		return
	}
	if err := a.wg.RemovePeer(req.PublicKey); err != nil {
		log.Printf("node-agent: remove peer: %v", err)
		agentJSON(w, http.StatusBadGateway, map[string]string{"error": "wg_error"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// allowedIP accepts one IPv4 host address inside the subnet: not the network address, not the
// broadcast address and not the first host (that is the server itself).
func (a *agent) allowedIP(s string) bool {
	ip := net.ParseIP(s).To4()
	if ip == nil || a.cfg.AllowedSubnet == nil || !a.cfg.AllowedSubnet.Contains(ip) {
		return false
	}
	base := a.cfg.AllowedSubnet.IP.To4()
	mask := a.cfg.AllowedSubnet.Mask
	if base == nil || len(mask) != 4 {
		return false
	}
	network, broadcast, first := make(net.IP, 4), make(net.IP, 4), make(net.IP, 4)
	for i := 0; i < 4; i++ {
		network[i] = base[i] & mask[i]
		broadcast[i] = base[i] | ^mask[i]
	}
	copy(first, network)
	first[3]++
	return !ip.Equal(network) && !ip.Equal(broadcast) && !ip.Equal(first)
}

// validKey: standard base64 of exactly 32 bytes (a WireGuard key). optional allows "".
func validKey(s string, optional bool) bool {
	if s == "" {
		return optional
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func decodeAgentBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		agentJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_body"})
		return false
	}
	return true
}

func agentJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
