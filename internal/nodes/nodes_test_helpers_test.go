package nodes

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"sort"
	"sync"
	"testing"
)

// key returns a syntactically valid WireGuard key (base64 of 32 random bytes).
func key(t testing.TB) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func mustCIDR(t testing.TB, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// fakeWG is an in-memory WireGuard interface.
type fakeWG struct {
	mu      sync.Mutex
	peers   map[string][2]string // public key -> {psk, allowed ip}
	failAdd bool
	failRem bool
	failLst bool
}

func newFakeWG() *fakeWG { return &fakeWG{peers: map[string][2]string{}} }

func (f *fakeWG) AddPeer(pub, psk, ip string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAdd {
		return errors.New("wg add failed")
	}
	f.peers[pub] = [2]string{psk, ip}
	return nil
}

func (f *fakeWG) RemovePeer(pub string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRem {
		return errors.New("wg remove failed")
	}
	delete(f.peers, pub)
	return nil
}

func (f *fakeWG) ListPeerKeys() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failLst {
		return nil, errors.New("wg list failed")
	}
	keys := make([]string, 0, len(f.peers))
	for k := range f.peers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func (f *fakeWG) has(pub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.peers[pub]
	return ok
}
