package webhook

import (
	"context"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

var perPodIssued = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "decoy_perpod_tokens_total",
	Help: "Per-pod decoy tokens by result: issued, or failed (the shared bait was mounted instead).",
}, []string{"result"})

func init() { metrics.Registry.MustRegister(perPodIssued) }

// +kubebuilder:rbac:groups="",resources=serviceaccounts/token,verbs=create

// Minter gives a pod its own decoy token: it requests a new token for the
// decoy service account and stores it, in the bait's format, in a Secret
// named after the token's ID. The admission policy decoy-operator-token-guard
// limits token requests to the decoy identities.
type Minter struct {
	// Client writes with its own rate limit, not through a cache.
	Client           client.Client
	KubeconfigServer string
	CAData           []byte
	// Lifetime of each token. The issued-token sweep renews them before
	// they expire.
	Lifetime time.Duration
	// Timeout bounds issuing one token, inside the webhook's own timeout.
	Timeout time.Duration
}

// Issue creates the pod's Secret and returns its name.
func (m *Minter) Issue(ctx context.Context, pod *corev1.Pod, namespace string, pol *decoyv1.DecoyPolicy, b decoyv1.Bait) (string, error) {
	if pol.Spec.ServiceAccount == nil {
		return "", fmt.Errorf("policy %s has no service account", pol.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, m.Timeout)
	defer cancel()
	sa := pol.Spec.ServiceAccount.Name
	token, claims, err := MintToken(ctx, m.Client, namespace, sa, m.Lifetime)
	if err != nil {
		return "", err
	}
	key, content, err := decoy.BaitContent(b, m.KubeconfigServer, m.CAData, namespace, sa, token)
	if err != nil {
		return "", err
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace, Name: decoy.PerPodSecretName(b.Name, claims.JTI),
			Labels: b.Metadata.Labels, Annotations: b.Metadata.Annotations,
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{key: []byte(content)},
	}
	// Deleted with the pod's owner until the sweep ties it to the pod
	// itself (its name and UID aren't known yet).
	if owner := metav1.GetControllerOfNoCopy(pod); owner != nil {
		o := *owner
		f := false
		o.BlockOwnerDeletion = &f
		sec.OwnerReferences = []metav1.OwnerReference{o}
	}
	if err := m.Client.Create(ctx, sec); err != nil {
		return "", fmt.Errorf("create %s: %w", sec.Name, err)
	}
	return sec.Name, nil
}

// MintToken requests a token for a decoy service account.
func MintToken(ctx context.Context, c client.Client, namespace, sa string, lifetime time.Duration) (string, decoy.Claims, error) {
	secs := int64(lifetime.Seconds())
	tr := &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &secs}}
	if err := c.SubResource("token").Create(ctx, &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: sa}}, tr); err != nil {
		return "", decoy.Claims{}, fmt.Errorf("token request for %s/%s: %w", namespace, sa, err)
	}
	claims, err := decoy.ParseToken(tr.Status.Token)
	if err != nil {
		return "", decoy.Claims{}, err
	}
	return tr.Status.Token, claims, nil
}
