package controller

import (
	"context"
	"fmt"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/decoy"
	"github.com/matt-simons/decoy-operator/internal/falco"
)

const (
	// rulesDebounce gathers changes into one write: with thousands of
	// Plants, writing the rules on every reconcile would be quadratic at
	// startup.
	rulesDebounce = 2 * time.Second
	rulesRetry    = 30 * time.Second

	// rulesBudget bounds the rendered Falco rules, which cover every bait
	// and Plant and are written to a ConfigMap (1 MiB at most) and
	// Rulesfiles. At 120 to 140 bytes a namespace, that is about 7,000
	// namespaces. Plants accepted at the same moment can overshoot it a
	// little, within the margin to the ConfigMap's limit.
	rulesBudget = 896 << 10
)

// rulesResult is the outcome of the last rules write.
type rulesResult struct {
	synced   bool
	falcoErr error // Rulesfiles; reported in AlertsProgrammed
	err      error // the rules ConfigMap
}

// TriggerRules asks for the rules to be rewritten soon. Many calls in
// quick succession lead to one write.
func (r *Core) TriggerRules() {
	select {
	case r.kick() <- struct{}{}:
	default:
	}
}

func (r *Core) kick() chan struct{} {
	r.rulesOnce.Do(func() {
		r.rulesKick = make(chan struct{}, 1)
		r.BaitEvents = make(chan event.GenericEvent, 1024)
	})
	return r.rulesKick
}

// lastRules returns the last rules write.
func (r *Core) lastRules() rulesResult {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	return r.rules
}

// RulesWriter is the loop that writes the rules: run it with the manager.
func (r *Core) RulesWriter() manager.Runnable { r.kick(); return rulesWriter{r} }

type rulesWriter struct{ r *Core }

// NeedLeaderElection: one writer.
func (w rulesWriter) NeedLeaderElection() bool { return true }

func (w rulesWriter) Start(ctx context.Context) error {
	r := w.r
	logger := log.FromContext(ctx).WithName("rules")
	next := time.NewTimer(0)
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.kick():
		case <-next.C:
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(rulesDebounce):
		}
		select { // changes during the wait are in this write
		case <-r.kick():
		default:
		}
		falcoErr, err := r.syncRules(ctx)
		r.rulesMu.Lock()
		r.rules = rulesResult{synced: true, falcoErr: falcoErr, err: err}
		r.rulesMu.Unlock()
		wait := driftCheckInterval
		if err != nil || falcoErr != nil {
			logger.Error(fmt.Errorf("%w; %w", err, falcoErr), "writing the rules; will retry")
			wait = rulesRetry
		}
		next.Reset(wait)
		r.notifyBaits(ctx)
	}
}

// notifyBaits re-checks every bait, so AlertsProgrammed follows the write.
func (r *Core) notifyBaits(ctx context.Context) {
	var list decoyv1.ClusterBaitList
	if err := r.Client.List(ctx, &list); err != nil {
		return
	}
	for i := range list.Items {
		select {
		case r.BaitEvents <- event.GenericEvent{Object: &list.Items[i]}:
		default: // the queue is full of re-checks already
		}
	}
}

// syncRules writes the rules for every bait and Plant: the rules
// ConfigMap (for Sysdig and manual installs), falco-operator Rulesfiles if
// configured, and Sysdig Secure if configured. Rulesfile errors are
// returned separately so they never block the ConfigMap.
func (r *Core) syncRules(ctx context.Context) (falcoErr, err error) {
	cat, err := catalog.Load(ctx, r.Client)
	if err != nil {
		return nil, err
	}
	inv := r.inventory(cat)
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	falcoErr = r.syncRulesfiles(ctx, inv)
	if r.Sysdig != nil {
		r.sysdigErr, r.sysdigTried = r.syncSysdig(ctx, inv), true
	}
	return falcoErr, r.syncRulesConfigMap(ctx, inv)
}

// inventory is what the rules watch: every bait's identities and copies.
func (r *Core) inventory(cat *catalog.Catalog) falco.Inventory {
	inv := falco.Inventory{}
	if r.HeartbeatUser != "" {
		inv.Users = append(inv.Users, r.HeartbeatUser)
	}
	if r.OperatorUsername != "" {
		inv.ExcludedUsers = append(inv.ExcludedUsers, r.OperatorUsername)
	}
	for _, b := range cat.Baits {
		if sa := b.Spec.ServiceAccountName(); sa != "" {
			for _, id := range b.Status.Identities {
				inv.Users = append(inv.Users, decoy.Username(id.Namespace, sa))
				inv.SecretNames = append(inv.SecretNames, id.TokenSecret)
				inv.SecretNamespaces = append(inv.SecretNamespaces, id.Namespace)
			}
		}
		for _, p := range b.Plants {
			for _, o := range p.Status.Objects {
				if o.Kind == kindSecret {
					inv.SecretNames = append(inv.SecretNames, o.Name)
					inv.SecretNamespaces = append(inv.SecretNamespaces, p.Namespace)
				}
			}
			if p.Spec.Pod != nil {
				inv.MountNamespaces = append(inv.MountNamespaces, p.Namespace)
				inv.MountPaths = append(inv.MountPaths, p.Spec.Pod.MountPath)
			}
		}
		if b.Spec.ListAlertEnabled() {
			inv.ListNamespaces = append(inv.ListNamespaces, b.Namespaces()...)
			if la := b.Spec.SecretListAlert; la != nil {
				inv.ListClusterWide = inv.ListClusterWide || la.ClusterWide
				inv.ListExcludedUsers = append(inv.ListExcludedUsers, la.ExcludedUsers...)
				inv.ListExcludedPrefixes = append(inv.ListExcludedPrefixes, la.ExcludedUserPrefixes...)
			}
		}
	}
	return inv
}

// rulesFit reports whether the rules still fit with plant's copies added:
// a Plant not yet placed is only accepted if they do.
func (r *Core) rulesFit(ctx context.Context, plant *decoyv1.Plant, bait *decoyv1.ClusterBait) (bool, int, error) {
	cat, err := catalog.Load(ctx, r.Client)
	if err != nil {
		return false, 0, err
	}
	b := cat.Bait(bait.Name)
	if b == nil {
		return false, 0, fmt.Errorf("bait %s not found", bait.Name)
	}
	p := plant.DeepCopy()
	p.Status.Objects = expectedObjects(p)
	b.Plants = append(b.Plants, p)
	if sa := bait.Spec.ServiceAccountName(); sa != "" && b.Identity(p.Namespace) == nil {
		b.Status.Identities = append(b.Status.Identities, decoyv1.Identity{Namespace: p.Namespace,
			TokenSecret: decoy.TokenSecretName(sa, string(bait.UID), p.Namespace)})
	}
	rules, err := falco.Render(r.inventory(cat))
	if err != nil {
		return false, 0, err
	}
	return len(rules) <= rulesBudget, len(rules), nil
}

// expectedObjects are what placing a Plant will record.
func expectedObjects(p *decoyv1.Plant) []decoyv1.ObjectRef {
	switch {
	case p.Spec.Secret != nil:
		return []decoyv1.ObjectRef{{Kind: kindSecret, Name: p.Spec.Secret.Name}}
	case p.Spec.ConfigMap != nil:
		return []decoyv1.ObjectRef{{Kind: kindConfigMap, Name: p.Spec.ConfigMap.Name}}
	default:
		return []decoyv1.ObjectRef{{Kind: kindSecret, Name: p.PodSecretName()}}
	}
}
