package nodes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// RemoteClient controls a WireGuard interface on another machine through its node agent.
type RemoteClient struct {
	base  *url.URL
	token string
	http  *http.Client
}

// NewRemoteClient validates the agent URL. The bearer token travels in every request, so
// plain http:// is refused unless allowInsecure is set (development only).
func NewRemoteClient(rawURL, token string, allowInsecure bool) (*RemoteClient, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(rawURL), "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid control_url %q", rawURL)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && allowInsecure) {
		return nil, fmt.Errorf("control_url must be https:// (set NODE_ALLOW_INSECURE_HTTP=true only for development)")
	}
	if token == "" {
		return nil, errors.New("missing node token")
	}
	return &RemoteClient{
		base:  u,
		token: token,
		http: &http.Client{
			Timeout: 5 * time.Second,
			// Never follow redirects: they could carry the bearer token to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *RemoteClient) do(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base.String()+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// err can embed the URL but never the Authorization header.
		return fmt.Errorf("node %s: %w", c.base.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("node %s: %s %s -> HTTP %d", c.base.Host, method, path, resp.StatusCode)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func (c *RemoteClient) AddPeer(publicKey, presharedKey, allowedIP string) error {
	return c.do(http.MethodPut, AgentPathPeers, AddPeerRequest{PublicKey: publicKey, PresharedKey: presharedKey, AllowedIP: allowedIP}, nil)
}

func (c *RemoteClient) RemovePeer(publicKey string) error {
	return c.do(http.MethodPost, AgentPathRemove, RemovePeerRequest{PublicKey: publicKey}, nil)
}

func (c *RemoteClient) ListPeerKeys() ([]string, error) {
	var out PeersResponse
	if err := c.do(http.MethodGet, AgentPathPeers, nil, &out); err != nil {
		return nil, err
	}
	return out.PublicKeys, nil
}
