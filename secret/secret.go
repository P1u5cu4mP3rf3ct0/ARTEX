// Package secret provides application-level encryption at rest for sensitive
// configuration values (LLM API keys, notification-channel credentials, MCP
// environment variables). Values are encrypted with AES-256-GCM using a key held
// outside the database and the browsable data directory.
//
// Design goals:
//   - Backward compatible: a stored value without the "enc:v1:" prefix is treated
//     as legacy plaintext and returned unchanged by Dec, so an un-migrated database
//     keeps working.
//   - jsonb-safe: EncJSON wraps the ciphertext as a valid JSON object
//     {"_enc":"..."} so it can live in a jsonb column without breaking it.
//   - Fail-open on read: any decryption error returns the input unchanged rather
//     than corrupting a value; a missing key disables encryption (pass-through).
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	prefix      = "enc:v1:"
	keyFilename = "secret.key"
)

var (
	mu   sync.RWMutex
	aead cipher.AEAD
)

// SetKey installs a 32-byte AES-256 key. A nil/empty key disables encryption
// (Enc becomes a pass-through), so reads of legacy plaintext still work.
func SetKey(key []byte) error {
	if len(key) == 0 {
		mu.Lock()
		aead = nil
		mu.Unlock()
		return nil
	}
	if len(key) != 32 {
		return errors.New("secret key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	mu.Lock()
	aead = g
	mu.Unlock()
	return nil
}

// Enabled reports whether an encryption key is installed.
func Enabled() bool {
	mu.RLock()
	defer mu.RUnlock()
	return aead != nil
}

// IsEnc reports whether a string is an encrypted value produced by Enc.
func IsEnc(s string) bool { return strings.HasPrefix(s, prefix) }

// Enc encrypts a plaintext string for storage. Empty input, an already-encrypted
// value, and the no-key case are returned unchanged.
func Enc(s string) string {
	if s == "" || strings.HasPrefix(s, prefix) {
		return s
	}
	mu.RLock()
	g := aead
	mu.RUnlock()
	if g == nil {
		return s
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return s
	}
	ct := g.Seal(nonce, nonce, []byte(s), nil)
	return prefix + base64.StdEncoding.EncodeToString(ct)
}

// Dec reverses Enc. A value without the prefix (legacy plaintext) and any
// decryption error return the input unchanged.
func Dec(s string) string {
	if !strings.HasPrefix(s, prefix) {
		return s
	}
	mu.RLock()
	g := aead
	mu.RUnlock()
	if g == nil {
		return s
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, prefix))
	if err != nil || len(raw) < g.NonceSize() {
		return s
	}
	nonce, ct := raw[:g.NonceSize()], raw[g.NonceSize():]
	pt, err := g.Open(nil, nonce, ct, nil)
	if err != nil {
		return s
	}
	return string(pt)
}

type encWrap struct {
	Enc string `json:"_enc"`
}

// EncJSON encrypts a raw JSON value and returns a JSON object {"_enc":"..."} that
// is itself valid JSON, safe for a jsonb column. Empty, no-key, and already-wrapped
// input are returned unchanged.
func EncJSON(raw []byte) []byte {
	if len(raw) == 0 || !Enabled() || isWrapped(raw) {
		return raw
	}
	out, err := json.Marshal(encWrap{Enc: Enc(string(raw))})
	if err != nil {
		return raw
	}
	return out
}

// DecJSON reverses EncJSON. A plain (unwrapped) value is returned unchanged.
func DecJSON(raw []byte) []byte {
	if !isWrapped(raw) {
		return raw
	}
	var w encWrap
	if err := json.Unmarshal(raw, &w); err != nil || w.Enc == "" {
		return raw
	}
	return []byte(Dec(w.Enc))
}

func isWrapped(raw []byte) bool {
	if !strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		return false
	}
	var w encWrap
	if err := json.Unmarshal(raw, &w); err != nil {
		return false
	}
	return strings.HasPrefix(w.Enc, prefix)
}

// LoadOrCreateKey resolves the 32-byte key from the ARTEX_SECRET_KEY environment
// variable (base64 of 32 bytes, or a raw 32-byte string) when set, otherwise from
// keyDir/secret.key, generating and persisting one (mode 0600) if absent. The key
// lives next to jwt.key, outside the browsable data directory.
func LoadOrCreateKey(keyDir string) ([]byte, error) {
	if env := strings.TrimSpace(os.Getenv("ARTEX_SECRET_KEY")); env != "" {
		if b, err := base64.StdEncoding.DecodeString(env); err == nil && len(b) == 32 {
			return b, nil
		}
		if len(env) == 32 {
			return []byte(env), nil
		}
		return nil, errors.New("ARTEX_SECRET_KEY must be a raw 32-byte string or base64 of 32 bytes")
	}
	path := filepath.Join(keyDir, keyFilename)
	if data, err := os.ReadFile(path); err == nil {
		if raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data))); derr == nil && len(raw) == 32 {
			return raw, nil
		}
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
