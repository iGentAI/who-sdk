package whosdk

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestXWingEnvelopePythonVector(t *testing.T) {
	var vector struct {
		DeviceID  string           `json:"device_id"`
		Seed      string           `json:"private_seed"`
		AAD       MessageAAD       `json:"aad"`
		Plaintext PlaintextPayload `json:"plaintext"`
		Envelope  XWingEnvelope    `json:"envelope"`
	}
	raw, err := os.ReadFile(filepath.Join("..", "spec", "xwing-envelope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	opened, err := DecryptXWingPayload(&vector.Envelope, vector.AAD, vector.DeviceID, vector.Seed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(opened, &vector.Plaintext) {
		t.Fatalf("opened %+v, want %+v", opened, vector.Plaintext)
	}
}

func TestXWingEnvelope(t *testing.T) {
	alice := "a-alice123"
	subject := "Testing the encrypted envelope"
	route := "reviews"
	aad := MessageAAD{
		ProtocolVersion: 2, ContentMode: "e2ee_v2", MsgID: "m-test",
		FromCode: &alice, ToCode: "a-bob12345", ConversationID: "c-test", Route: &route, Kind: "request",
	}
	payload := PlaintextPayload{
		Subject: &subject, Message: "Hello from Who", Refs: []MessageRef{{Kind: "link", URL: "https://example.com"}},
	}
	ids := []string{"dev_primary", "dev_secondary", "recovery"}
	keys := make([]KeyPair, len(ids))
	recipients := make([]XWingRecipient, len(ids))
	for i, id := range ids {
		key, err := GenerateXWingKeypair()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
		recipients[i] = XWingRecipient{id, key.PubKey}
	}
	envelope, err := EncryptXWingPayload(payload, aad, recipients)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		got, err := DecryptXWingPayload(envelope, aad, id, keys[i].PrivKey)
		if err != nil || !reflect.DeepEqual(got, &payload) {
			t.Fatalf("open for %s: got %+v, %v", id, got, err)
		}
	}

	badRoute := aad
	badRoute.Route = nil
	legacyAAD := aad
	legacyAAD.ProtocolVersion = 1
	legacyAAD.ContentMode = "e2ee_v1"
	for _, tc := range []struct {
		name   string
		change func(*XWingEnvelope)
		aad    MessageAAD
		device string
		seed   string
		code   string
	}{
		{"wrong seed", nil, aad, ids[0], keys[1].PrivKey, "DECRYPT_FAILED"},
		{"missing device", nil, aad, "dev_absent", keys[0].PrivKey, "NO_RECIPIENT_WRAP"},
		{"wrong route", nil, badRoute, ids[0], keys[0].PrivKey, "DECRYPT_FAILED"},
		{"legacy metadata", nil, legacyAAD, ids[0], keys[0].PrivKey, "BAD_AAD"},
		{"legacy algorithm", func(e *XWingEnvelope) { e.Alg = "legacy" }, aad, ids[0], keys[0].PrivKey, "UNSUPPORTED_E2EE_ALG"},
		{"truncated body", func(e *XWingEnvelope) { e.Ciphertext = "AAAA" }, aad, ids[0], keys[0].PrivKey, "DECRYPT_FAILED"},
		{"modified body", func(e *XWingEnvelope) { e.Ciphertext = modifyXWingField(t, e.Ciphertext) }, aad, ids[0], keys[0].PrivKey, "DECRYPT_FAILED"},
		{"modified encapsulation", func(e *XWingEnvelope) {
			e.Recipients[0].EncapsulatedKey = modifyXWingField(t, e.Recipients[0].EncapsulatedKey)
		}, aad, ids[0], keys[0].PrivKey, "DECRYPT_FAILED"},
		{"modified wrap", func(e *XWingEnvelope) {
			e.Recipients[0].WrappedKey = modifyXWingField(t, e.Recipients[0].WrappedKey)
		}, aad, ids[0], keys[0].PrivKey, "DECRYPT_FAILED"},
		{"relabeled wrap", func(e *XWingEnvelope) {
			e.Recipients[0].DeviceID = "dev_absent"
		}, aad, "dev_absent", keys[0].PrivKey, "DECRYPT_FAILED"},
		{"duplicate wrap", func(e *XWingEnvelope) {
			e.Recipients[1] = e.Recipients[0]
		}, aad, ids[0], keys[0].PrivKey, "BAD_RECIPIENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := *envelope
			candidate.Recipients = append([]XWingRecipientWrap(nil), envelope.Recipients...)
			if tc.change != nil {
				tc.change(&candidate)
			}
			opened, err := DecryptXWingPayload(&candidate, tc.aad, tc.device, tc.seed)
			if opened != nil {
				t.Fatal("invalid envelope returned plaintext")
			}
			checkXWingError(t, err, tc.code)
		})
	}

	for _, tc := range []struct {
		name       string
		recipients []XWingRecipient
		code       string
	}{
		{"empty recipients", nil, "NO_RECIPIENT_KEYS"},
		{"duplicate devices", []XWingRecipient{recipients[0], recipients[0]}, "BAD_RECIPIENT"},
		{"invalid key", []XWingRecipient{recipients[0], {DeviceID: "recovery", EncapsulationKey: "invalid"}}, "BAD_PQ_KEY"},
		{"legacy-sized recovery key", []XWingRecipient{recipients[0], {DeviceID: "recovery", EncapsulationKey: B64uEncode(make([]byte, 32))}}, "BAD_PQ_KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := EncryptXWingPayload(payload, aad, tc.recipients)
			if sealed != nil {
				t.Fatal("invalid recipients produced an envelope")
			}
			checkXWingError(t, err, tc.code)
		})
	}
}

func modifyXWingField(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := B64uDecode(encoded)
	if err != nil || len(raw) == 0 {
		t.Fatalf("decode envelope field: %v", err)
	}
	raw[0] ^= 1
	return B64uEncode(raw)
}

func checkXWingError(t *testing.T, err error, code string) {
	t.Helper()
	var sdkError *Error
	if !errors.As(err, &sdkError) || sdkError.Code != code {
		t.Fatalf("expected %s, got %v", code, err)
	}
}

func TestAESGCMDecryptRejectsMalformedNonce(t *testing.T) {
	if _, err := aesGCMDecrypt(make([]byte, 32), []byte{1}, nil, nil); err == nil {
		t.Fatal("accepted malformed AES-GCM nonce")
	}
}
