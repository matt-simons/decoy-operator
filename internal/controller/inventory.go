package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// The inventory is a durable copy of what a policy created, kept in a
// ConfigMap in the operator's namespace. Decoys carry no owner references
// or labels, so the policy's status is otherwise the only record; status is
// easily lost (a backup restore that drops it, a `kubectl replace`). If the
// status has no record, the operator recovers it from the inventory, so it
// can still update and clean up its decoys. The ConfigMap is owned by the
// policy and removed with it.

const (
	inventoryKey      = "inventory.json"
	kindDecoyPolicy   = "DecoyPolicy"
	kindHoneyEndpoint = "HoneyEndpoint"
)

type inventory struct {
	Placements []decoyv1.Placement `json:"placements,omitempty"`
}

func inventoryName(kind, owner string) string {
	prefix := "decoy-inventory-"
	if kind == kindHoneyEndpoint {
		prefix = "decoy-inventory-honey-"
	}
	name := prefix + owner
	if len(name) <= 253 {
		return name
	}
	sum := sha256.Sum256([]byte(owner))
	return prefix + hex.EncodeToString(sum[:])
}

// loadInventory returns the inventory written for this very object (same
// UID), or nil.
func (r *DecoyPolicyReconciler) loadInventory(ctx context.Context, kind, name string, uid types.UID) (*inventory, error) {
	var cm corev1.ConfigMap
	err := r.Reader.Get(ctx, client.ObjectKey{Namespace: r.OperatorNamespace, Name: inventoryName(kind, name)}, &cm)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(cm.OwnerReferences) == 0 || cm.OwnerReferences[0].UID != uid {
		return nil, nil
	}
	var inv inventory
	if err := json.Unmarshal([]byte(cm.Data[inventoryKey]), &inv); err != nil {
		return nil, err
	}
	return &inv, nil
}

// recoverStatus fills a DecoyPolicy's empty ownership record from its
// inventory.
func (r *DecoyPolicyReconciler) recoverStatus(ctx context.Context, policy *decoyv1.DecoyPolicy) error {
	if len(policy.Status.Placements) > 0 {
		return nil
	}
	inv, err := r.loadInventory(ctx, kindDecoyPolicy, policy.Name, policy.UID)
	if err != nil || inv == nil || len(inv.Placements) == 0 {
		return err
	}
	policy.Status.Placements = inv.Placements
	log.FromContext(ctx).Info("status had no record of created decoys; recovered it from the inventory", "namespaces", len(inv.Placements))
	return nil
}

// saveInventory writes the ownership record if it changed. The ConfigMap is
// owned by the DecoyPolicy or HoneyEndpoint and removed with it.
func (r *DecoyPolicyReconciler) saveInventory(ctx context.Context, kind, name string, uid types.UID, placements []decoyv1.Placement) error {
	raw, err := json.Marshal(inventory{Placements: placements})
	if err != nil {
		return err
	}
	owner := []metav1.OwnerReference{{APIVersion: decoyv1.GroupVersion.String(), Kind: kind, Name: name, UID: uid}}
	var cur corev1.ConfigMap
	err = r.Reader.Get(ctx, client.ObjectKey{Namespace: r.OperatorNamespace, Name: inventoryName(kind, name)}, &cur)
	switch {
	case apierrors.IsNotFound(err):
		return r.Client.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: r.OperatorNamespace, Name: inventoryName(kind, name), OwnerReferences: owner},
			Data:       map[string]string{inventoryKey: string(raw)},
		})
	case err != nil:
		return err
	}
	if cur.Data[inventoryKey] == string(raw) && equality.Semantic.DeepEqual(cur.OwnerReferences, owner) {
		return nil
	}
	cur.OwnerReferences = owner
	cur.Data = map[string]string{inventoryKey: string(raw)}
	return r.Client.Update(ctx, &cur)
}
