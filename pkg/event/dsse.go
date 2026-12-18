package event

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Key custody of an event signer.
const (
	CustodyFile    = "file"
	CustodyTransit = "openbao-transit"
)

// KeySigner is the raw Ed25519 operation behind a Signer; it is skgate's contract.KeySigner (an in-process key or OpenBao Transit).
type KeySigner interface {
	Public() ed25519.PublicKey
	SignMessage(msg []byte) ([]byte, error)
	Custody() string
}

// Signature and Envelope are DSSE, field-compatible with skgate's signed statements.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// PAE is the DSSE pre-authentication encoding the signature covers.
func PAE(payloadType string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))), payload...)
}

// KeyID is "sha256:<hex of the raw public key>" (skgate and skil convention).
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Signer signs events with an event-signer key.
type Signer struct {
	key   KeySigner
	keyID string
}

// NewSigner wraps a KeySigner.
func NewSigner(k KeySigner) (*Signer, error) {
	if k == nil || len(k.Public()) != ed25519.PublicKeySize {
		return nil, errors.New("event key: no valid Ed25519 public key")
	}
	return &Signer{key: k, keyID: KeyID(k.Public())}, nil
}

func (s *Signer) KeyID() string             { return s.keyID }
func (s *Signer) Public() ed25519.PublicKey { return s.key.Public() }
func (s *Signer) Custody() string           { return s.key.Custody() }

// Sign validates ev and returns its DSSE envelope and the payload bytes (the exact ADP body). The signature is checked against the signer's
// own public key before it is used.
func (s *Signer) Sign(ev *Event, now time.Time) (*Envelope, []byte, error) {
	if err := ev.Validate(now); err != nil {
		return nil, nil, err
	}
	payload, err := ev.Marshal()
	if err != nil {
		return nil, nil, err
	}
	msg := PAE(PayloadType, payload)
	sig, err := s.key.SignMessage(msg)
	if err != nil {
		return nil, nil, fmt.Errorf("event key (%s): %w", s.key.Custody(), err)
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(s.key.Public(), msg, sig) {
		return nil, nil, fmt.Errorf("event key (%s): the signature does not verify under the signer's public key", s.key.Custody())
	}
	return &Envelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{{KeyID: s.keyID, Sig: base64.StdEncoding.EncodeToString(sig)}}}, payload, nil
}

// memoryKey is a KeySigner over an in-process key (file custody).
type memoryKey struct{ priv ed25519.PrivateKey }

func (m memoryKey) Public() ed25519.PublicKey { return m.priv.Public().(ed25519.PublicKey) }
func (m memoryKey) Custody() string           { return CustodyFile }
func (m memoryKey) SignMessage(msg []byte) ([]byte, error) {
	return ed25519.Sign(m.priv, msg), nil
}

// NewMemoryKey wraps a private key (tests and the file loader).
func NewMemoryKey(priv ed25519.PrivateKey) KeySigner { return memoryKey{priv: priv} }

// LoadKeyFile reads a hex-encoded Ed25519 private key (32-byte seed or 64-byte key), skgate's key file format. The file must be a regular
// file not accessible to group or others. File custody is for non-production use; production uses Transit (NewTransitSigner).
func LoadKeyFile(path string) (KeySigner, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("event key: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("event key: not a regular file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("event key %s must not be readable by group or others (mode %o); use chmod 600", path, st.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("event key: %w", err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("event key: not hex-encoded")
	}
	switch len(b) {
	case ed25519.SeedSize:
		return memoryKey{priv: ed25519.NewKeyFromSeed(b)}, nil
	case ed25519.PrivateKeySize:
		priv := ed25519.PrivateKey(b)
		if !bytes.Equal(ed25519.NewKeyFromSeed(priv.Seed()), priv) {
			return nil, errors.New("event key: inconsistent 64-byte key")
		}
		return memoryKey{priv: priv}, nil
	}
	return nil, errors.New("event key: want a 32-byte seed or 64-byte Ed25519 private key in hex")
}

// LoadPublicKeyFile reads a hex-encoded Ed25519 public key (the format skgate's PublicKeyHex writes).
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key %s: want 32 bytes in hex", path)
	}
	return ed25519.PublicKey(b), nil
}

// Verification errors.
var (
	ErrPayloadType = errors.New("event: wrong payloadType")
	ErrSignature   = errors.New("event: no valid signature by a trusted event-signer key")
)

// TrustedKeys are the event-signer public keys a verifier accepts, by key id. Keep them separate from every other purpose's keys.
type TrustedKeys map[string]ed25519.PublicKey

// Trust builds TrustedKeys from public keys.
func Trust(keys ...ed25519.PublicKey) TrustedKeys {
	t := TrustedKeys{}
	for _, k := range keys {
		t[KeyID(k)] = k
	}
	return t
}

// Verify checks a DSSE envelope (raw JSON) and returns the event and the payload bytes. It compares payloadType exactly before decoding,
// selects the key by keyid, verifies over the received payload bytes, then decodes strictly and validates (payload-types.md verifier rules).
func Verify(raw []byte, keys TrustedKeys, now time.Time) (*Event, []byte, error) {
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, nil, fmt.Errorf("event: malformed envelope: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, errors.New("event: data after the envelope")
	}
	if env.PayloadType != PayloadType {
		return nil, nil, fmt.Errorf("%w: %q", ErrPayloadType, env.PayloadType)
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, nil, errors.New("event: payload is not base64")
	}
	ok := false
	for _, s := range env.Signatures {
		pub, known := keys[s.KeyID]
		if !known {
			continue
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, PAE(env.PayloadType, payload), sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, nil, ErrSignature
	}
	ev, err := DecodeStrict(payload)
	if err != nil {
		return nil, nil, err
	}
	if err := ev.Validate(now); err != nil {
		return nil, nil, err
	}
	return ev, payload, nil
}
