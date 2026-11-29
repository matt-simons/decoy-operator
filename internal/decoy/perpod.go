package decoy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"k8s.io/client-go/tools/clientcmd"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// BaitContent is the key and value a bait holds for a token.
func BaitContent(b decoyv1.Bait, server string, caData []byte, namespace, saName, token string) (string, string, error) {
	if b.Format == decoyv1.BaitFormatToken {
		key := b.Key
		if key == "" {
			key = "token"
		}
		return key, token, nil
	}
	key := b.Key
	if key == "" {
		key = "kubeconfig"
	}
	if b.Server != "" {
		server = b.Server
	}
	kc, err := Kubeconfig(server, caData, namespace, saName, token)
	return key, string(kc), err
}

// Claims are the parts of a service-account token the operator reads. The
// token is one the operator minted itself, so its signature isn't checked.
type Claims struct {
	JTI       string `json:"jti"`
	Subject   string `json:"sub"`
	ExpiresAt int64  `json:"exp"`
}

// ParseToken reads a token's claims.
func ParseToken(token string) (Claims, error) {
	var c Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c, errors.New("not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.JTI == "" {
		return c, errors.New("token has no jti: the API server is older than Kubernetes 1.29")
	}
	return c, nil
}

// Expiry is when the token stops working.
func (c Claims) Expiry() time.Time { return time.Unix(c.ExpiresAt, 0) }

// CredentialID is how the API server records a token in audit events
// (user.extra["authentication.kubernetes.io/credential-id"]).
func (c Claims) CredentialID() string { return "JTI=" + c.JTI }

// JTIFromCredentialID reverses CredentialID.
func JTIFromCredentialID(id string) (string, bool) {
	jti, ok := strings.CutPrefix(id, "JTI=")
	return jti, ok && jti != ""
}

// PerPodSecretName is the Secret holding a pod's own copy of a bait. It is
// derived from the token's ID, so the ID in an audit event leads back to
// the Secret, and from there to the pod that mounts it.
func PerPodSecretName(baitName, jti string) string {
	sum := sha256.Sum256([]byte(jti))
	const alphabet = "bcdfghjklmnpqrstvwxz2456789"
	h := hex.EncodeToString(sum[:])
	suffix := make([]byte, 8)
	for i := range suffix {
		suffix[i] = alphabet[int(h[i*2]^h[i*2+1])%len(alphabet)]
	}
	name := baitName
	if len(name) > 253-9 {
		name = strings.TrimRight(name[:253-9], "-.")
	}
	return name + "-" + string(suffix)
}

// Issued records which pod a per-pod token was issued to. The operator
// keeps these in a ConfigMap per policy (IssuedConfigMapName), keyed by
// token ID, so a token still names its pod after the pod is gone.
type Issued struct {
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod"`
	PodUID    string    `json:"podUID"`
	Node      string    `json:"node,omitempty"`
	Secret    string    `json:"secret"`
	Expires   time.Time `json:"expires"`
	LastSeen  time.Time `json:"lastSeen"`
}

// IssuedConfigMapName is the first shard of the per-policy record of
// issued tokens, in the operator's namespace. Before v0.1.1 it was the
// whole record.
func IssuedConfigMapName(policy string) string {
	name := "decoy-issued-" + policy
	if len(name) > 253 {
		sum := sha256.Sum256([]byte(policy))
		name = "decoy-issued-" + hex.EncodeToString(sum[:])[:32]
	}
	return name
}

// The record of issued tokens is split across IssuedShards ConfigMaps,
// each token in the one its ID hashes to, so a lookup reads one
// ConfigMap and the record isn't bound by one ConfigMap's 1 MiB limit.
// Shards are created only when they hold something.
const IssuedShards = 16

// IssuedShardBytes bounds one shard's data, safely under the 1 MiB a
// ConfigMap can hold. At about 340 bytes a record, the 16 shards hold
// about 40,000 tokens per policy.
const IssuedShardBytes = 900 << 10

// IssuedShard is the shard a token ID is recorded in.
func IssuedShard(jti string) int {
	sum := sha256.Sum256([]byte(jti))
	return int(sum[0]) % IssuedShards
}

// IssuedShardName is the name of a shard of a policy's record. Shard 0
// keeps the name the whole record had before it was split.
func IssuedShardName(policy string, shard int) string {
	name := IssuedConfigMapName(policy)
	if shard == 0 {
		return name
	}
	suffix := "-" + strconv.Itoa(shard)
	if len(name)+len(suffix) > 253 {
		sum := sha256.Sum256([]byte(policy))
		name = "decoy-issued-" + hex.EncodeToString(sum[:])[:32]
	}
	return name + suffix
}

// TokenFromBait extracts the token from a bait's content.
func TokenFromBait(b decoyv1.Bait, data map[string][]byte) (string, bool) {
	key := b.Key
	if b.Format == decoyv1.BaitFormatToken {
		if key == "" {
			key = "token"
		}
		t := strings.TrimSpace(string(data[key]))
		return t, t != ""
	}
	if key == "" {
		key = "kubeconfig"
	}
	cfg, err := clientcmd.Load(data[key])
	if err != nil {
		return "", false
	}
	for _, u := range cfg.AuthInfos {
		if u.Token != "" {
			return u.Token, true
		}
	}
	return "", false
}
