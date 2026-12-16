package whosdk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
)

// XWingEnvelopeAlgorithm identifies Who's e2ee_v2 envelope.
const XWingEnvelopeAlgorithm = "hpke-xwing-hkdf-sha256-aes256gcm"

const (
	xWingWrapDomain     = "who.igent.dev/e2ee_v2/wrap\x00"
	xWingPublicKeySize  = 1216
	xWingPrivateKeySize = 32
	xWingEncSize        = 1120
	contentKeySize      = 32
	xWingWrappedKeySize = contentKeySize + 16 // HPKE AES-GCM tag
)

type XWingRecipient struct {
	DeviceID         string
	EncapsulationKey string
}

type XWingRecipientWrap struct {
	DeviceID        string `json:"device_id"`
	EncapsulatedKey string `json:"encapsulated_key"`
	WrappedKey      string `json:"wrapped_key"`
}

// XWingEnvelope wraps the content key with HPKE base mode for each recipient.
// Ciphertext has the AES-GCM nonce prefixed. The envelope needs a sender signature.
type XWingEnvelope struct {
	Alg        string               `json:"alg"`
	Ciphertext string               `json:"ciphertext"`
	Recipients []XWingRecipientWrap `json:"recipients"`
}

// GenerateXWingKeypair returns an HPKE public key and its private seed.
func GenerateXWingKeypair() (KeyPair, error) {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return KeyPair{}, err
	}
	seed, err := key.Bytes()
	if err != nil {
		return KeyPair{}, err
	}
	defer clear(seed)
	return KeyPair{PubKey: B64uEncode(key.PublicKey().Bytes()), PrivKey: B64uEncode(seed)}, nil
}

func IsValidEncryptionPublicKey(encoded string) bool {
	raw, err := decodeCanonicalBase64(encoded, xWingPublicKeySize)
	if err != nil {
		return false
	}
	_, err = hpke.MLKEM768X25519().NewPublicKey(raw)
	return err == nil
}

// EncryptXWingPayload seals a message to authenticated recipient keys.
// Callers must authenticate all recipient keys and sign the envelope before delivery.
func EncryptXWingPayload(payload PlaintextPayload, aad MessageAAD, recipients []XWingRecipient) (*XWingEnvelope, error) {
	bodyAAD, err := xWingBodyAAD(aad)
	if err != nil {
		return nil, err
	}
	return encryptXWingWithAAD(payload, bodyAAD, func(deviceID string) ([]byte, error) {
		return xWingWrapInfo(aad, deviceID)
	}, recipients)
}

func encryptXWingMapPayload(payload PlaintextPayload, aad map[string]any, recipients []XWingRecipient) (*XWingEnvelope, error) {
	if aad == nil {
		return nil, &Error{Code: "BAD_AAD", Message: "X-Wing requires bound e2ee_v2 message metadata"}
	}
	pv, okPV := asInt64(aad["protocol_version"])
	if !okPV || pv != 2 || strVal(aad["content_mode"]) != "e2ee_v2" ||
		strVal(aad["from_code"]) == "" || strVal(aad["msg_id"]) == "" ||
		strVal(aad["to_code"]) == "" || strVal(aad["conversation_id"]) == "" || strVal(aad["kind"]) == "" {
		return nil, &Error{Code: "BAD_AAD", Message: "X-Wing requires bound e2ee_v2 message metadata"}
	}
	bodyVal, err := CanonicalJSON(map[string]any{"alg": XWingEnvelopeAlgorithm, "aad": aad})
	if err != nil {
		return nil, err
	}
	return encryptXWingWithAAD(payload, []byte(bodyVal), func(deviceID string) ([]byte, error) {
		infoVal, err := CanonicalJSON(map[string]any{"alg": XWingEnvelopeAlgorithm, "device_id": deviceID, "aad": aad})
		if err != nil {
			return nil, err
		}
		return []byte(xWingWrapDomain + infoVal), nil
	}, recipients)
}

func encryptXWingWithAAD(payload PlaintextPayload, bodyAAD []byte, wrapInfo func(deviceID string) ([]byte, error), recipients []XWingRecipient) (*XWingEnvelope, error) {
	if len(recipients) == 0 {
		return nil, &Error{Code: "NO_RECIPIENT_KEYS", Message: "an X-Wing recipient key is required"}
	}
	seen := make(map[string]struct{}, len(recipients))
	contentKey := make([]byte, contentKeySize)
	if _, err := rand.Read(contentKey); err != nil {
		return nil, err
	}
	defer clear(contentKey)

	out := &XWingEnvelope{
		Alg:        XWingEnvelopeAlgorithm,
		Recipients: make([]XWingRecipientWrap, 0, len(recipients)),
	}
	for _, recipient := range recipients {
		if err := checkXWingDeviceID(seen, recipient.DeviceID); err != nil {
			return nil, err
		}
		rawKey, err := decodeCanonicalBase64(recipient.EncapsulationKey, xWingPublicKeySize)
		if err != nil {
			return nil, &Error{Code: "BAD_PQ_KEY", Message: "invalid X-Wing public key encoding"}
		}
		key, err := hpke.MLKEM768X25519().NewPublicKey(rawKey)
		if err != nil {
			return nil, &Error{Code: "BAD_PQ_KEY", Message: "invalid X-Wing public key"}
		}
		info, err := wrapInfo(recipient.DeviceID)
		if err != nil {
			return nil, err
		}
		sealed, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, contentKey)
		if err != nil {
			return nil, err
		}
		if len(sealed) != xWingEncSize+xWingWrappedKeySize {
			return nil, &Error{Code: "BAD_PQ_WRAP", Message: "unexpected X-Wing HPKE output size"}
		}
		out.Recipients = append(out.Recipients, XWingRecipientWrap{
			DeviceID:        recipient.DeviceID,
			EncapsulatedKey: B64uEncode(sealed[:xWingEncSize]),
			WrappedKey:      B64uEncode(sealed[xWingEncSize:]),
		})
	}
	gcm, err := xWingBodyAEAD(contentKey)
	if err != nil {
		return nil, err
	}
	if payload.Refs == nil {
		payload.Refs = []MessageRef{}
	}
	plain, err := marshalNoEscape(payload)
	if err != nil {
		return nil, err
	}
	out.Ciphertext = B64uEncode(gcm.Seal(nil, nil, plain, bodyAAD))
	return out, nil
}

// DecryptXWingPayload opens only the named device's wrap. Callers must
// authenticate the sender and bind the AAD to the expected message separately.
func DecryptXWingPayload(envelope *XWingEnvelope, aad MessageAAD, deviceID, privateSeed string) (*PlaintextPayload, error) {
	bodyAAD, err := xWingBodyAAD(aad)
	if err != nil {
		return nil, err
	}
	info, err := xWingWrapInfo(aad, deviceID)
	if err != nil {
		return nil, err
	}
	return decryptXWingWithAAD(envelope, bodyAAD, info, deviceID, privateSeed)
}

func decryptXWingMapPayload(envelope *XWingEnvelope, aad map[string]any, deviceID, privateSeed string) (*PlaintextPayload, error) {
	if aad == nil {
		return nil, &Error{Code: "BAD_AAD", Message: "X-Wing requires bound e2ee_v2 message metadata"}
	}
	pv, okPV := asInt64(aad["protocol_version"])
	if !okPV || pv != 2 || strVal(aad["content_mode"]) != "e2ee_v2" ||
		strVal(aad["from_code"]) == "" || strVal(aad["msg_id"]) == "" ||
		strVal(aad["to_code"]) == "" || strVal(aad["conversation_id"]) == "" || strVal(aad["kind"]) == "" {
		return nil, &Error{Code: "BAD_AAD", Message: "X-Wing requires bound e2ee_v2 message metadata"}
	}
	bodyVal, err := CanonicalJSON(map[string]any{"alg": XWingEnvelopeAlgorithm, "aad": aad})
	if err != nil {
		return nil, err
	}
	infoVal, err := CanonicalJSON(map[string]any{"alg": XWingEnvelopeAlgorithm, "device_id": deviceID, "aad": aad})
	if err != nil {
		return nil, err
	}
	return decryptXWingWithAAD(envelope, []byte(bodyVal), []byte(xWingWrapDomain+infoVal), deviceID, privateSeed)
}

func decryptXWingWithAAD(envelope *XWingEnvelope, bodyAAD, info []byte, deviceID, privateSeed string) (*PlaintextPayload, error) {
	if envelope == nil || envelope.Alg != XWingEnvelopeAlgorithm {
		return nil, &Error{Code: "UNSUPPORTED_E2EE_ALG", Message: "expected X-Wing envelope"}
	}
	seen := make(map[string]struct{}, len(envelope.Recipients))
	var selected *XWingRecipientWrap
	for i := range envelope.Recipients {
		wrap := &envelope.Recipients[i]
		if err := checkXWingDeviceID(seen, wrap.DeviceID); err != nil {
			return nil, err
		}
		if wrap.DeviceID == deviceID {
			selected = wrap
		}
	}
	if selected == nil {
		return nil, &Error{Code: "NO_RECIPIENT_WRAP", Message: "no X-Wing wrap for this device"}
	}
	seed, err := decodeCanonicalBase64(privateSeed, xWingPrivateKeySize)
	if err != nil {
		return nil, &Error{Code: "BAD_PQ_KEY", Message: "invalid X-Wing private seed encoding"}
	}
	defer clear(seed)
	key, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	enc, err := decodeCanonicalBase64(selected.EncapsulatedKey, xWingEncSize)
	if err != nil {
		return nil, xWingOpenError()
	}
	wrapped, err := decodeCanonicalBase64(selected.WrappedKey, xWingWrappedKeySize)
	if err != nil {
		return nil, xWingOpenError()
	}
	contentKey, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, append(enc, wrapped...))
	if err != nil {
		return nil, xWingOpenError()
	}
	defer clear(contentKey)
	gcm, err := xWingBodyAEAD(contentKey)
	if err != nil {
		return nil, err
	}
	body, err := decodeCanonicalBase64(envelope.Ciphertext, -1)
	if err != nil {
		return nil, xWingOpenError()
	}
	plain, err := gcm.Open(nil, nil, body, bodyAAD)
	if err != nil {
		return nil, xWingOpenError()
	}
	var decoded PlaintextPayload
	if err := json.Unmarshal(plain, &decoded); err != nil {
		return nil, xWingOpenError()
	}
	return &decoded, nil
}

func xWingBodyAAD(aad MessageAAD) ([]byte, error) {
	if aad.ProtocolVersion != 2 || aad.ContentMode != "e2ee_v2" ||
		aad.FromCode == nil || *aad.FromCode == "" || aad.MsgID == "" ||
		aad.ToCode == "" || aad.ConversationID == "" || aad.Kind == "" {
		return nil, &Error{Code: "BAD_AAD", Message: "X-Wing requires bound e2ee_v2 message metadata"}
	}
	value, err := CanonicalJSON(map[string]any{"alg": XWingEnvelopeAlgorithm, "aad": aad})
	return []byte(value), err
}

func xWingWrapInfo(aad MessageAAD, deviceID string) ([]byte, error) {
	value, err := CanonicalJSON(map[string]any{"alg": XWingEnvelopeAlgorithm, "device_id": deviceID, "aad": aad})
	return []byte(xWingWrapDomain + value), err
}

func xWingBodyAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func checkXWingDeviceID(seen map[string]struct{}, id string) error {
	if !DeviceIDRe.MatchString(id) {
		return &Error{Code: "BAD_RECIPIENT", Message: "invalid X-Wing recipient device ID"}
	}
	if _, duplicate := seen[id]; duplicate {
		return &Error{Code: "BAD_RECIPIENT", Message: "duplicate X-Wing recipient device ID"}
	}
	seen[id] = struct{}{}
	return nil
}

func decodeCanonicalBase64(value string, size int) ([]byte, error) {
	encoding := base64.RawURLEncoding.Strict()
	if size >= 0 && len(value) != encoding.EncodedLen(size) {
		return nil, &Error{Code: "BAD_ENCODING", Message: "unexpected encoded length"}
	}
	raw, err := encoding.DecodeString(value)
	if err != nil || encoding.EncodeToString(raw) != value || (size >= 0 && len(raw) != size) {
		return nil, &Error{Code: "BAD_ENCODING", Message: "expected canonical base64url"}
	}
	return raw, nil
}

func xWingOpenError() error {
	return &Error{Code: "DECRYPT_FAILED", Message: "could not authenticate the X-Wing envelope for this device"}
}
