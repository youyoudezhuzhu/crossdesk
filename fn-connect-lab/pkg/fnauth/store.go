package fnauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// EncryptedSessionStore persists Session data encrypted at rest with AES-256-GCM
// using a local 32-byte key file (0600) in the same restricted state directory.
// Note: Production CrossDesk clients will use OS Keychain / Windows DPAPI / Android Keystore.
type EncryptedSessionStore struct {
	Dir string
}

func DefaultStoreDir() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		home, err2 := os.UserHomeDir()
		if err2 != nil {
			return "", err
		}
		cfgDir = filepath.Join(home, ".config")
	}
	return filepath.Join(cfgDir, "fn-connect-lab"), nil
}

func (s *EncryptedSessionStore) sessionPath() string {
	return filepath.Join(s.Dir, "session.enc")
}

func (s *EncryptedSessionStore) keyPath() string {
	return filepath.Join(s.Dir, ".store.key")
}

func (s *EncryptedSessionStore) loadOrCreateKey() ([]byte, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(s.keyPath())
	if err == nil && len(raw) == 32 {
		return raw, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.keyPath(), key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *EncryptedSessionStore) Save(sess *Session) error {
	if sess == nil {
		return errors.New("nil session")
	}
	key, err := s.loadOrCreateKey()
	if err != nil {
		return err
	}
	plain, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nonce, nonce, plain, nil)
	tmp := s.sessionPath() + ".tmp"
	if err := os.WriteFile(tmp, ct, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.sessionPath())
}

func (s *EncryptedSessionStore) Load() (*Session, error) {
	key, err := os.ReadFile(s.keyPath())
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		sum := sha256.Sum256(key)
		key = sum[:]
	}
	ct, err := os.ReadFile(s.sessionPath())
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ct) < ns {
		return nil, fmt.Errorf("corrupted encrypted session file")
	}
	plain, err := gcm.Open(nil, ct[:ns], ct[ns:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt session failed: %w", err)
	}
	var sess Session
	if err := json.Unmarshal(plain, &sess); err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *EncryptedSessionStore) Clear() error {
	_ = os.Remove(s.sessionPath())
	_ = os.Remove(s.keyPath())
	return nil
}
