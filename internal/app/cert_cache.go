package app

import (
	"context"
	"crypto/x509"
	"sync"
	"time"
)

// CachedCertificate holds public X.509 certificate metadata and its resolved
// issuer chain for a signing profile. It never stores secrets or OTPs.
type CachedCertificate struct {
	CertID    string
	Cert      *x509.Certificate
	Chain     []*x509.Certificate
	FetchedAt time.Time
	ExpiresAt time.Time
}

// CertCache caches public X.509 certificates and AIA-resolved issuer chains per
// profile so repeated metadata lookups (e.g. CSC credentials/info) do not hit
// Aruba listCert on every request and never consume an OTP.
type CertCache struct {
	ttl     time.Duration
	now     func() time.Time
	mu      sync.RWMutex
	entries map[string]CachedCertificate
	loads   map[string]*sync.Mutex
}

// NewCertCache returns a certificate cache with the given TTL. A non-positive
// TTL disables caching so every Get fetches fresh metadata.
func NewCertCache(ttl time.Duration) *CertCache {
	return &CertCache{
		ttl:     ttl,
		now:     time.Now,
		entries: map[string]CachedCertificate{},
		loads:   map[string]*sync.Mutex{},
	}
}

func (c *CertCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *CertCache) profileMutex(key string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.loads[key]
	if !ok {
		m = &sync.Mutex{}
		c.loads[key] = m
	}
	return m
}

// Get returns the cached certificate and chain for key, or invokes loader once
// per key on a cache miss or expiry.
func (c *CertCache) Get(ctx context.Context, key string, loader func(context.Context) (Certificate, []*x509.Certificate, error)) (CachedCertificate, error) {
	now := c.clock()
	if c.ttl > 0 {
		c.mu.RLock()
		entry, ok := c.entries[key]
		c.mu.RUnlock()
		if ok && now.Before(entry.ExpiresAt) {
			return cloneCachedCertificate(entry), nil
		}
	}

	// Serialize concurrent misses for the same profile so we only call listCert once.
	m := c.profileMutex(key)
	m.Lock()
	defer m.Unlock()

	now = c.clock()
	if c.ttl > 0 {
		c.mu.RLock()
		entry, ok := c.entries[key]
		c.mu.RUnlock()
		if ok && now.Before(entry.ExpiresAt) {
			return cloneCachedCertificate(entry), nil
		}
	}

	cert, chain, err := loader(ctx)
	if err != nil {
		return CachedCertificate{}, err
	}
	if len(chain) == 0 && cert.Cert != nil {
		chain = []*x509.Certificate{cert.Cert}
	}
	fetched := c.clock()
	expires := fetched.Add(c.ttl)
	if cert.Cert != nil && cert.Cert.NotAfter.Before(expires) {
		expires = cert.Cert.NotAfter
	}
	entry := CachedCertificate{
		CertID:    cert.ID,
		Cert:      cert.Cert,
		Chain:     append([]*x509.Certificate(nil), chain...),
		FetchedAt: fetched,
		ExpiresAt: expires,
	}
	if c.ttl > 0 {
		c.mu.Lock()
		c.entries[key] = entry
		c.mu.Unlock()
	}
	return cloneCachedCertificate(entry), nil
}

// Invalidate drops any cached certificate for key.
func (c *CertCache) Invalidate(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}

func cloneCachedCertificate(e CachedCertificate) CachedCertificate {
	e.Chain = append([]*x509.Certificate(nil), e.Chain...)
	return e
}
