package whosdk

import "crypto/mldsa"

func GenerateSigningKeypair() (KeyPair, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return KeyPair{}, err
	}
	seed := key.Bytes()
	defer clear(seed)
	return KeyPair{PubKey: B64uEncode(key.PublicKey().Bytes()), PrivKey: B64uEncode(seed)}, nil
}

func DeriveSigningPublicKey(privB64u string) (string, error) {
	key, err := parseSigningPrivateKey(privB64u)
	if err != nil {
		return "", err
	}
	return B64uEncode(key.PublicKey().Bytes()), nil
}

func SignIdentity(privB64u, message string) (string, error) {
	key, err := parseSigningPrivateKey(privB64u)
	if err != nil {
		return "", err
	}
	sig, err := key.Sign(nil, []byte(message), nil)
	if err != nil {
		return "", err
	}
	return B64uEncode(sig), nil
}

func IsValidSigningPublicKey(encoded string) bool {
	_, err := parseSigningPublicKey(encoded)
	return err == nil
}

func VerifyIdentity(pubB64u, message, sigB64u string) bool {
	params := mldsa.MLDSA44()
	sig, err := decodeCanonicalBase64(sigB64u, params.SignatureSize())
	if err != nil {
		return false
	}
	key, err := parseSigningPublicKey(pubB64u)
	return err == nil && mldsa.Verify(key, []byte(message), sig, nil) == nil
}

func parseSigningPrivateKey(encoded string) (*mldsa.PrivateKey, error) {
	seed, err := decodeCanonicalBase64(encoded, mldsa.PrivateKeySize)
	if err != nil {
		return nil, &Error{Code: "INVALID_KEY", Message: "invalid ML-DSA-44 private seed"}
	}
	defer clear(seed)
	return mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
}

func parseSigningPublicKey(encoded string) (*mldsa.PublicKey, error) {
	params := mldsa.MLDSA44()
	raw, err := decodeCanonicalBase64(encoded, params.PublicKeySize())
	if err != nil {
		return nil, err
	}
	return mldsa.NewPublicKey(params, raw)
}
