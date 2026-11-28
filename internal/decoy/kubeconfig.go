// Package decoy builds the contents of decoy objects.
package decoy

import (
	"crypto/sha256"
	"encoding/hex"

	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// Kubeconfig returns a kubeconfig for the given token. The cluster, user and
// context names look like ones written by `oc login`.
func Kubeconfig(server string, caData []byte, namespace, username, token string) ([]byte, error) {
	const cluster = "cluster"
	ctxName := namespace + "/" + cluster + "/" + username

	cfg := clientcmdapi.NewConfig()
	c := clientcmdapi.NewCluster()
	c.Server = server
	if len(caData) > 0 {
		c.CertificateAuthorityData = caData
	} else {
		c.InsecureSkipTLSVerify = true
	}
	cfg.Clusters[cluster] = c

	u := clientcmdapi.NewAuthInfo()
	u.Token = token
	cfg.AuthInfos[username] = u

	kctx := clientcmdapi.NewContext()
	kctx.Cluster = cluster
	kctx.AuthInfo = username
	kctx.Namespace = namespace
	cfg.Contexts[ctxName] = kctx
	cfg.CurrentContext = ctxName

	return clientcmd.Write(*cfg)
}

// TokenSecretName returns a stable name for the decoy's token Secret that
// matches the "<sa>-token-<suffix>" names Kubernetes used to generate.
func TokenSecretName(saName, policyUID, namespace string) string {
	sum := sha256.Sum256([]byte(policyUID + "/" + namespace + "/" + saName))
	// Kubernetes' random suffixes use a restricted alphabet; map hex into it.
	const alphabet = "bcdfghjklmnpqrstvwxz2456789"
	h := hex.EncodeToString(sum[:])
	suffix := make([]byte, 5)
	for i := range suffix {
		suffix[i] = alphabet[int(h[i])%len(alphabet)]
	}
	name := saName + "-token-" + string(suffix)
	if len(name) > 253 {
		name = name[len(name)-253:]
	}
	return name
}

// Username is how a service account appears in Kubernetes audit logs.
func Username(namespace, saName string) string {
	return "system:serviceaccount:" + namespace + ":" + saName
}
