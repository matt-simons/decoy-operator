package alerts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TokenSecretName holds the receiver's URL token. Anyone who has it can post
// alerts, so it lives only in the operator's namespace and in the Falco
// Config CRs.
const TokenSecretName = "decoy-alert-receiver-token"

// EnsureToken returns the receiver token, creating it on first start. Every
// replica reads the same Secret.
func EnsureToken(ctx context.Context, reader client.Reader, c client.Client, namespace string) (string, error) {
	return EnsureNamedToken(ctx, reader, c, namespace, TokenSecretName, "")
}

// HoneyTokenSecretName holds the token the honey server uses to report
// hits. A copy is kept in the honey namespace for the honey pods.
const HoneyTokenSecretName = "decoy-honey-report-token"

// EnsureNamedToken returns the token in Secret name, creating it if
// missing. If value is set, the Secret is created with it (used to copy a
// token into another namespace).
func EnsureNamedToken(ctx context.Context, reader client.Reader, c client.Client, namespace, name, value string) (string, error) {
	key := client.ObjectKey{Namespace: namespace, Name: name}
	for range 3 {
		var s corev1.Secret
		err := reader.Get(ctx, key, &s)
		if err == nil {
			if t := string(s.Data["token"]); len(t) >= 32 {
				return t, nil
			}
			return "", fmt.Errorf("secret %s has no usable token", key)
		}
		if !apierrors.IsNotFound(err) {
			return "", err
		}
		tok := value
		if tok == "" {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return "", err
			}
			tok = hex.EncodeToString(b)
		}
		s = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Data:       map[string][]byte{"token": []byte(tok)},
		}
		if err := c.Create(ctx, &s); err != nil && !apierrors.IsAlreadyExists(err) {
			return "", err
		}
	}
	return "", fmt.Errorf("could not create or read %s", key)
}
