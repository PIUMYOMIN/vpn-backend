// Package nodes manages the registry of VPN servers (vpn_servers) and how the backend
// controls the WireGuard peers on each of them.
//
// A server whose control_url is empty runs WireGuard on the same host as the backend and is
// driven through wgctrl. Any other server runs cmd/node-agent, a small authenticated HTTP
// service in front of its WireGuard interface; RemoteClient speaks to it.
package nodes

// Node-agent HTTP API (all requests carry "Authorization: Bearer <token>").
const (
	AgentPathHealth = "/v1/health"       // GET
	AgentPathPeers  = "/v1/peers"        // GET list, PUT add
	AgentPathRemove = "/v1/peers/remove" // POST (public keys contain "/" and "+", so not a URL path)
)

type AddPeerRequest struct {
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key"`
	AllowedIP    string `json:"allowed_ip"`
}

type RemovePeerRequest struct {
	PublicKey string `json:"public_key"`
}

type PeersResponse struct {
	PublicKeys []string `json:"public_keys"`
}

type HealthResponse struct {
	Status    string `json:"status"`
	Interface string `json:"interface"`
	Peers     int    `json:"peers"`
}

// PeerController is what the backend needs from a WireGuard interface, local or remote.
type PeerController interface {
	AddPeer(publicKey, presharedKey, allowedIP string) error
	RemovePeer(publicKey string) error
	ListPeerKeys() ([]string, error)
}
