// Package sysdig keeps the decoy rules in Sysdig Secure.
//
// The endpoints and payloads follow Sysdig's own Terraform provider
// (sysdiglabs/terraform-provider-sysdig, internal/client/v2): rules under
// /api/secure/rules, lists under /api/secure/falco/lists, macros under
// /api/secure/falco/macros, with Bearer authentication. Lists and macros
// have no lookup by name, so the IDs of the objects created are kept in a
// state ConfigMap.
//
// Rules only fire once they are part of a runtime policy. Adding the decoy
// rules to a policy is a one-time step done in Sysdig (see the README).
package sysdig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// SecretName holds the API token (key api-token), in the operator's
	// namespace.
	SecretName = "decoy-sysdig"
	// StateConfigMap records the IDs of the objects created in Sysdig.
	StateConfigMap = "decoy-sysdig-state"
)

// Condition is a rule condition.
type Condition struct {
	Condition  string `json:"condition"`
	Components []any  `json:"components"`
}

// RuleDetails is the Falco part of a rule.
type RuleDetails struct {
	RuleType  string    `json:"ruleType"`
	Source    string    `json:"source,omitempty"`
	Output    string    `json:"output"`
	Priority  string    `json:"priority"`
	Condition Condition `json:"condition"`
}

// Rule is a Sysdig Falco rule.
type Rule struct {
	ID          int         `json:"id,omitempty"`
	Name        string      `json:"name"`
	Description string      `json:"description,omitempty"`
	Tags        []string    `json:"tags"`
	Details     RuleDetails `json:"details"`
	Version     int         `json:"version,omitempty"`
}

// ListItems wraps a list's items.
type ListItems struct {
	Items []string `json:"items"`
}

// List is a Sysdig Falco list.
type List struct {
	ID      int       `json:"id,omitempty"`
	Name    string    `json:"name"`
	Items   ListItems `json:"items"`
	Append  bool      `json:"append"`
	Version int       `json:"version,omitempty"`
}

// Macro is a Sysdig Falco macro.
type Macro struct {
	ID        int       `json:"id,omitempty"`
	Name      string    `json:"name"`
	Condition Condition `json:"condition"`
	Append    bool      `json:"append"`
	Version   int       `json:"version,omitempty"`
}

// Client talks to the Sysdig Secure API.
type Client struct {
	URL   string // e.g. https://secure.sysdig.com or https://eu1.app.sysdig.com
	Token string
	HTTP  *http.Client
}

// ErrNotFound is returned for 404s.
var ErrNotFound = errors.New("not found")

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.URL, "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return ErrNotFound
	case resp.StatusCode >= 300:
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Object is one list, macro or rule to keep in Sysdig.
type Object struct {
	Kind string // list, macro, rule
	Name string
	// Body is the object without id/version.
	Body any
}

func (o Object) key() string { return o.Kind + "/" + o.Name }

// ObjectsFrom converts rendered Falco rules-file items (maps with list,
// macro or rule keys) into Sysdig objects.
func ObjectsFrom(items []map[string]any) ([]Object, error) {
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	var out []Object
	for _, it := range items {
		switch {
		case it["list"] != nil:
			var vals []string
			switch v := it["items"].(type) {
			case []string:
				vals = v
			case []any:
				for _, x := range v {
					vals = append(vals, fmt.Sprint(x))
				}
			}
			out = append(out, Object{Kind: "list", Name: str(it, "list"), Body: List{Name: str(it, "list"), Items: ListItems{Items: vals}}})
		case it["macro"] != nil:
			out = append(out, Object{Kind: "macro", Name: str(it, "macro"),
				Body: Macro{Name: str(it, "macro"), Condition: Condition{Condition: str(it, "condition"), Components: []any{}}}})
		case it["rule"] != nil:
			var tags []string
			switch v := it["tags"].(type) {
			case []string:
				tags = v
			case []any:
				for _, x := range v {
					tags = append(tags, fmt.Sprint(x))
				}
			}
			if tags == nil {
				tags = []string{}
			}
			out = append(out, Object{Kind: "rule", Name: str(it, "rule"), Body: Rule{
				Name: str(it, "rule"), Description: str(it, "desc"), Tags: tags,
				Details: RuleDetails{
					RuleType: "FALCO", Source: str(it, "source"), Output: str(it, "output"),
					Priority:  strings.ToLower(str(it, "priority")),
					Condition: Condition{Condition: str(it, "condition"), Components: []any{}},
				},
			}})
		default:
			return nil, fmt.Errorf("unsupported rules-file item %v", it)
		}
	}
	return out, nil
}

func path(kind string) string {
	switch kind {
	case "list":
		return "/api/secure/falco/lists"
	case "macro":
		return "/api/secure/falco/macros"
	default:
		return "/api/secure/rules"
	}
}

// Syncer keeps a set of objects in Sysdig, recording their IDs.
type Syncer struct {
	Client    *Client
	Reader    client.Reader
	Writer    client.Client
	Namespace string
}

// Sync creates or updates every object. It does nothing if the objects
// are unchanged since the last successful sync, unless that was more than
// an hour ago (to repair changes made in Sysdig).
func (s *Syncer) Sync(ctx context.Context, objs []Object) error {
	state, err := s.loadState(ctx)
	if err != nil {
		return err
	}
	sum := digest(objs)
	if state.Data["digest"] == sum {
		if t, err := time.Parse(time.RFC3339, state.Data["syncedAt"]); err == nil && time.Since(t) < time.Hour {
			return nil
		}
	}
	// Lists and macros before the rules that use them.
	order := map[string]int{"list": 0, "macro": 1, "rule": 2}
	sort.SliceStable(objs, func(i, j int) bool { return order[objs[i].Kind] < order[objs[j].Kind] })
	var errs []error
	for _, o := range objs {
		id, err := s.upsert(ctx, o, state.Data["id/"+o.key()])
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %q: %w", o.Kind, o.Name, err))
			continue
		}
		state.Data["id/"+o.key()] = strconv.Itoa(id)
	}
	if len(errs) == 0 {
		state.Data["digest"] = sum
		state.Data["syncedAt"] = time.Now().UTC().Format(time.RFC3339)
	}
	if err := s.saveState(ctx, state); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// upsert updates the object with the recorded ID, or creates it.
func (s *Syncer) upsert(ctx context.Context, o Object, idStr string) (int, error) {
	base := path(o.Kind)
	if id, err := strconv.Atoi(idStr); err == nil && id > 0 {
		var cur struct {
			ID      int `json:"id"`
			Version int `json:"version"`
		}
		err := s.Client.do(ctx, http.MethodGet, fmt.Sprintf("%s/%d", base, id), nil, &cur)
		switch {
		case err == nil:
			body := withIDVersion(o.Body, id, cur.Version)
			if err := s.Client.do(ctx, http.MethodPut, fmt.Sprintf("%s/%d?skipPolicyV2Msg=true", base, id), body, nil); err != nil {
				return 0, err
			}
			return id, nil
		case !errors.Is(err, ErrNotFound):
			return 0, err
		}
		// Deleted in Sysdig: create it again.
	}
	var created struct {
		ID int `json:"id"`
	}
	if err := s.Client.do(ctx, http.MethodPost, base+"?skipPolicyV2Msg=true", o.Body, &created); err != nil {
		return 0, err
	}
	if created.ID == 0 {
		return 0, fmt.Errorf("created, but Sysdig returned no id")
	}
	return created.ID, nil
}

func withIDVersion(body any, id, version int) any {
	switch b := body.(type) {
	case Rule:
		b.ID, b.Version = id, version
		return b
	case List:
		b.ID, b.Version = id, version
		return b
	case Macro:
		b.ID, b.Version = id, version
		return b
	}
	return body
}

func digest(objs []Object) string {
	b, _ := json.Marshal(objs)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Syncer) loadState(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: StateConfigMap}, &cm)
	if apierrors.IsNotFound(err) {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: StateConfigMap}, Data: map[string]string{}}, nil
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	return &cm, err
}

func (s *Syncer) saveState(ctx context.Context, cm *corev1.ConfigMap) error {
	if cm.ResourceVersion == "" {
		return s.Writer.Create(ctx, cm)
	}
	return s.Writer.Update(ctx, cm)
}
