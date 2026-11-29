package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"net/http"
	"net/http/httptest"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/falco"
	"github.com/matt-simons/decoy-operator/internal/heartbeat"
)

const token = "0123456789abcdef0123456789abcdef"

func pod(ns, name, ip string, hostNet bool, volumes ...corev1.Volume) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.PodSpec{
			NodeName:    "worker-1",
			HostNetwork: hostNet,
			Containers:  []corev1.Container{{Name: "app", Image: "shop/web:1.2"}},
			Volumes:     volumes,
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
	}
}

func decoyVolume() corev1.Volume {
	return corev1.Volume{Name: "argocd-config", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "argocd-deployer-kubeconfig"}}}
}

type fixture struct {
	r        *Receiver
	c        client.Client
	recorder *events.FakeRecorder
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)
	// The argocd-deployer bait, planted in shop's pods (shared copy
	// argocd-deployer-kubeconfig), with its identity there.
	pol := &decoyv1.ClusterBait{
		ObjectMeta: metav1.ObjectMeta{Name: "argocd-deployer"},
		Spec: decoyv1.ClusterBaitSpec{KubernetesToken: &decoyv1.KubernetesTokenGenerator{
			ServiceAccount: decoyv1.DecoyServiceAccount{Name: "argocd-deployer"}}},
		Status: decoyv1.ClusterBaitStatus{Identities: []decoyv1.Identity{{
			Namespace: "shop", ServiceAccountUID: "sa", TokenSecret: "argocd-deployer-token-x2k9p", TokenSecretUID: "tok",
		}}},
	}
	plant := &decoyv1.Plant{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-argocd"},
		Spec: decoyv1.PlantSpec{BaitRef: decoyv1.BaitRef{Name: "argocd-deployer"}, Pod: &decoyv1.PodLocation{
			MountPath: "/etc/argocd", SecretName: "argocd-deployer-kubeconfig", VolumeName: "argocd-config"}},
		Status: decoyv1.PlantStatus{
			Conditions: []metav1.Condition{{Type: catalog.ConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: metav1.Now()}},
			Objects:    []decoyv1.ObjectRef{{Kind: "Secret", Name: "argocd-deployer-kubeconfig", UID: "1"}},
		},
	}
	he := &decoyv1.HoneyEndpoint{ObjectMeta: metav1.ObjectMeta{Name: "shop-web"}}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.5"}}},
	}
	c := fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&decoyv1.ClusterBait{}, &decoyv1.HoneyEndpoint{}).
		WithObjects(pol, plant, he, node,
			pod("shop", "web-7d9", "10.244.1.7", false, decoyVolume()),
			pod("shop", "worker-55b", "10.244.1.8", false),
			pod("monitoring", "node-exporter", "10.0.0.5", true),
		).
		WithIndex(&corev1.Pod{}, "status.podIP", func(o client.Object) []string { return []string{o.(*corev1.Pod).Status.PodIP} }).
		WithIndex(&corev1.Pod{}, "spec.nodeName", func(o client.Object) []string { return []string{o.(*corev1.Pod).Spec.NodeName} }).
		Build()
	if err := c.Status().Update(context.Background(), pol); err != nil {
		t.Fatal(err)
	}
	rec := events.NewFakeRecorder(100)
	r := &Receiver{Token: token, Reader: c, Client: c, Recorder: rec, Log: logr.Discard()}
	// Workers are not started: post() drives the processor synchronously.
	r.Processor = &Processor{Trace: r.Trace, Client: c, Log: logr.Discard()}
	return &fixture{c: c, recorder: rec, r: r}
}

func (f *fixture) post(t *testing.T, path string, a any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(a)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(b)))
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	f.r.Processor.Sync(context.Background())
	return w
}

func (f *fixture) incidents(t *testing.T) []decoyv1.Incident {
	t.Helper()
	var p decoyv1.ClusterBait
	if err := f.c.Get(context.Background(), client.ObjectKey{Name: "argocd-deployer"}, &p); err != nil {
		t.Fatal(err)
	}
	return p.Status.Incidents
}

func credentialUsed(ip string) Alert {
	return Alert{
		Rule: falco.RuleCredentialUsed, Priority: "Critical", Time: time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC),
		OutputFields: map[string]any{
			"ka.user.name":          "system:serviceaccount:shop:argocd-deployer",
			"ka.verb":               "list",
			"ka.uri":                "/api/v1/namespaces/shop/secrets",
			falco.SourceIPJSONField: ip,
			"ka.useragent":          "curl/8.5",
		},
	}
}

func TestRejectsBadRequests(t *testing.T) {
	f := newFixture(t)
	if w := f.post(t, PathPrefix+"wrong", credentialUsed("10.244.1.7")); w.Code != http.StatusNotFound {
		t.Fatalf("wrong token: %d", w.Code)
	}
	req := httptest.NewRequest(http.MethodGet, PathPrefix+token, nil)
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
	if w := f.post(t, PathPrefix+token, Alert{Rule: "Terminal shell in container"}); w.Code != http.StatusNoContent {
		t.Fatalf("foreign rule: %d", w.Code)
	}
	if len(f.incidents(t)) != 0 {
		t.Fatal("no incident should be recorded")
	}
}

func TestCredentialUsedFromCompromisedPod(t *testing.T) {
	f := newFixture(t)
	if w := f.post(t, PathPrefix+token, credentialUsed("10.244.1.7")); w.Code != http.StatusAccepted {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	inc := f.incidents(t)
	if len(inc) != 1 {
		t.Fatalf("incidents: %+v", inc)
	}
	got := inc[0]
	if got.Pod != "shop/web-7d9" || got.Attribution != "pod-ip" || !got.DecoyMounted || got.Image != "shop/web:1.2" || got.SourceIP != "10.244.1.7" {
		t.Fatalf("bad attribution: %+v", got)
	}
	ev := <-f.recorder.Events
	if !strings.Contains(ev, "Warning DecoyCredentialUsed") || !strings.Contains(ev, "likely compromised") {
		t.Fatalf("pod event: %q", ev)
	}
}

func TestAttributionCases(t *testing.T) {
	cases := []struct {
		ip, pod, attribution string
		mounted              bool
	}{
		{"10.244.1.8", "shop/worker-55b", "pod-ip", false}, // pod without the decoy: token was passed around
		// Node IP (SNAT or host network): the one pod on that node with the
		// decoy mounted is the likely source.
		{"10.0.0.5", "shop/web-7d9", "node-decoy-mount", true},
		{"203.0.113.9", "", "outside-cluster", false},
		{"", "", "unknown", false},
	}
	for _, c := range cases {
		t.Run(c.attribution+" "+c.ip, func(t *testing.T) {
			f := newFixture(t)
			f.post(t, PathPrefix+token, credentialUsed(c.ip))
			got := f.incidents(t)[0]
			if got.Pod != c.pod || got.Attribution != c.attribution || got.DecoyMounted != c.mounted || got.Namespace != "shop" {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestFileReadNamesThePod(t *testing.T) {
	f := newFixture(t)
	f.post(t, PathPrefix+token, Alert{
		Rule: falco.RuleFileRead, Priority: "Critical",
		OutputFields: map[string]any{
			"k8s.ns.name": "shop", "k8s.pod.name": "web-7d9", "container.name": "app",
			"container.image.repository": "shop/web", "container.image.tag": "1.2",
			"proc.name": "cat", "proc.cmdline": "cat /etc/argocd/kubeconfig",
			"fd.name": "/etc/argocd/kubeconfig", "user.name": "www-data",
		},
	})
	got := f.incidents(t)[0]
	if got.Pod != "shop/web-7d9" || got.Attribution != "falco" || got.Process != "cat /etc/argocd/kubeconfig" || got.Image != "shop/web:1.2" || got.Detail != "/etc/argocd/kubeconfig" {
		t.Fatalf("got %+v", got)
	}
	if ev := <-f.recorder.Events; !strings.Contains(ev, "DecoyFileRead") || !strings.Contains(ev, "by process cat") {
		t.Fatalf("event %q", ev)
	}
}

func TestRepeatsAreMergedNotRetraced(t *testing.T) {
	f := newFixture(t)
	traces := 0
	trace := f.r.Trace
	f.r.Processor.Trace = func(ctx context.Context, it Item) (decoyv1.Incident, []string, error) {
		traces++
		return trace(ctx, it)
	}
	// An agent hammering the API with one stolen token: many requests, one source.
	for i := range 200 {
		a := credentialUsed("10.244.1.7")
		a.OutputFields["ka.uri"] = fmt.Sprintf("/api/v1/namespaces/shop/secrets/s%d", i)
		b, _ := json.Marshal(a)
		w := httptest.NewRecorder()
		f.r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, PathPrefix+token, strings.NewReader(string(b))))
		if w.Code != http.StatusAccepted {
			t.Fatalf("alert %d: %d", i, w.Code)
		}
	}
	f.r.Processor.Sync(context.Background())
	inc := f.incidents(t)
	if traces != 1 || len(inc) != 1 || inc[0].Count != 200 || inc[0].LastSeen == nil || inc[0].ID == "" {
		t.Fatalf("traces=%d incidents=%+v", traces, inc)
	}
	// Later repeats update the same incident.
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.7"))
	if inc := f.incidents(t); len(inc) != 1 || inc[0].Count != 201 {
		t.Fatalf("after another repeat: %+v", inc)
	}
}

func TestMergeWindowStartsNewIncident(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	f.r.Processor.Now = func() time.Time { return now }
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.7"))
	now = now.Add(61 * time.Second)
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.7"))
	if inc := f.incidents(t); len(inc) != 2 || inc[0].ID == inc[1].ID {
		t.Fatalf("incidents %+v", inc)
	}
}

func TestQueueFullDropsAndAnswers503(t *testing.T) {
	f := newFixture(t)
	f.r.Processor = &Processor{Trace: f.r.Trace, Client: f.c, Log: logr.Discard(), QueueSize: 2}
	codes := map[int]int{}
	for i := range 5 {
		// Distinct sources: each is new activity and needs a queue slot.
		w := httptest.NewRecorder()
		b, _ := json.Marshal(credentialUsed(fmt.Sprintf("203.0.113.%d", i)))
		f.r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, PathPrefix+token, strings.NewReader(string(b))))
		codes[w.Code]++
	}
	if codes[http.StatusAccepted] != 2 || codes[http.StatusServiceUnavailable] != 3 {
		t.Fatalf("codes %v", codes)
	}
	f.r.Processor.Sync(context.Background())
	if n := len(f.incidents(t)); n != 2 {
		t.Fatalf("incidents %d", n)
	}
}

func TestIncidentsNewestFirstAndCapped(t *testing.T) {
	f := newFixture(t)
	f.r.Recorder = nil
	for i := range MaxIncidents + 5 {
		// Distinct sources, so none are merged.
		a := credentialUsed(fmt.Sprintf("203.0.113.%d", i))
		a.Time = a.Time.Add(time.Duration(i) * time.Second)
		f.post(t, PathPrefix+token, a)
	}
	inc := f.incidents(t)
	if len(inc) != MaxIncidents || inc[0].SourceIP != fmt.Sprintf("203.0.113.%d", MaxIncidents+4) {
		t.Fatalf("len=%d first=%q", len(inc), inc[0].SourceIP)
	}
}

func TestOneStatusWritePerFlush(t *testing.T) {
	f := newFixture(t)
	f.r.Recorder = nil
	before := testutilCount(statusWrites)
	for i := range 30 {
		b, _ := json.Marshal(credentialUsed(fmt.Sprintf("203.0.113.%d", i)))
		w := httptest.NewRecorder()
		f.r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, PathPrefix+token, strings.NewReader(string(b))))
	}
	f.r.Processor.Sync(context.Background())
	if got := testutilCount(statusWrites) - before; got != 1 {
		t.Fatalf("30 new incidents took %v status writes, want 1", got)
	}
	if n := len(f.incidents(t)); n != MaxIncidents {
		t.Fatalf("incidents %d", n)
	}
}

func TestShutdownFinishesQueuedWorkAndRejectsNew(t *testing.T) {
	f := newFixture(t)
	f.r.Recorder = nil
	p := &Processor{Trace: f.r.Trace, Client: f.c, Log: logr.Discard(), Workers: 1, FlushInterval: time.Hour}
	f.r.Processor = p
	for i := range 50 {
		b, _ := json.Marshal(credentialUsed(fmt.Sprintf("203.0.113.%d", i)))
		w := httptest.NewRecorder()
		f.r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, PathPrefix+token, strings.NewReader(string(b))))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.Start(ctx); close(done) }()
	cancel() // shut down at once: the flush ticker never fires
	<-done
	if n := len(f.incidents(t)); n != MaxIncidents {
		t.Fatalf("incidents after shutdown: %d, want %d (all 50 written, newest 20 kept)", n, MaxIncidents)
	}
	if p.Submit(Item{Key: "late", Window: time.Minute, Alert: &Alert{Rule: "x"}}) {
		t.Fatal("must not accept work after shutdown")
	}
	if p.Ready(nil) == nil {
		t.Fatal("must not be ready after shutdown")
	}
}

// At shutdown the final write can lose a run of conflicts (the new leader
// writing the same status as it starts): it is retried until it lands, or
// the merged counts would be lost with the process.
func TestShutdownRetriesConflictingWrites(t *testing.T) {
	f := newFixture(t)
	f.r.Recorder = nil
	conflicts := 12 // more than one write's own retries
	c := interceptor.NewClient(f.c.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if conflicts > 0 {
				conflicts--
				return apierrors.NewConflict(schema.GroupResource{Resource: "clusterbaits"}, obj.GetName(), errors.New("changed"))
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	p := &Processor{Trace: f.r.Trace, Client: c, Log: logr.Discard(), Workers: 1, FlushInterval: time.Hour, DrainTimeout: 10 * time.Second}
	f.r.Processor = p
	for range 7 {
		b, _ := json.Marshal(credentialUsed("203.0.113.9"))
		f.r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, PathPrefix+token, strings.NewReader(string(b))))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.Start(ctx); close(done) }()
	cancel()
	<-done
	incs := f.incidents(t)
	if conflicts != 0 || len(incs) != 1 || incs[0].Count != 7 {
		t.Fatalf("after shutdown: %d conflicts left, incidents %+v", conflicts, incs)
	}
}

func TestHeartbeatAlertIsNotAnIncident(t *testing.T) {
	f := newFixture(t)
	seen := make(chan string, 1)
	f.r.HeartbeatUser = "system:serviceaccount:decoy-system:decoy-heartbeat"
	f.r.Heartbeat = &heartbeat.Recorder{Client: f.c, Namespace: "decoy-system", Log: logr.Discard()}
	a := credentialUsed("10.244.1.7")
	a.OutputFields["ka.user.name"] = f.r.HeartbeatUser
	a.OutputFields["ka.uri"] = "/api/v1/namespaces/decoy-system/configmaps/decoy-heartbeat-0123456789abcdef"
	if w := f.post(t, PathPrefix+token, a); w.Code != http.StatusAccepted {
		t.Fatalf("status %d", w.Code)
	}
	for range 50 {
		var cm corev1.ConfigMap
		if err := f.c.Get(context.Background(), client.ObjectKey{Namespace: "decoy-system", Name: heartbeat.ConfigMapName}, &cm); err == nil {
			for nonce := range cm.Data {
				seen <- nonce
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case n := <-seen:
		if n != "0123456789abcdef" {
			t.Fatalf("nonce %q", n)
		}
	default:
		t.Fatal("heartbeat not recorded")
	}
	if n := len(f.incidents(t)); n != 0 {
		t.Fatalf("heartbeat recorded as %d incident(s)", n)
	}
}

func TestNewIncidentNotifiedOnceNotPerRepeat(t *testing.T) {
	f := newFixture(t)
	var notified []decoyv1.Incident
	f.r.Processor.OnNew = func(inc decoyv1.Incident, policies []string) { notified = append(notified, inc) }
	for range 50 {
		f.post(t, PathPrefix+token, credentialUsed("10.244.1.7"))
	}
	if len(notified) != 1 || notified[0].Pod != "shop/web-7d9" || notified[0].ID == "" {
		t.Fatalf("notified %d times: %+v", len(notified), notified)
	}
}
