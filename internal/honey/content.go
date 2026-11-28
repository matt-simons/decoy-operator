// Package honey serves decoy paths (/.env, /.git/config, ...) on real
// application hosts and reports every request to the operator.
package honey

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"strings"
	"text/template"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// Response is what the honey server returns for one host and path.
type Response struct {
	Body         string `json:"body"`
	ContentType  string `json:"contentType"`
	StatusCode   int32  `json:"statusCode"`
	DelaySeconds int32  `json:"delaySeconds,omitempty"`
	// Endpoint (a HoneyEndpoint) and Namespace identify where the hit is
	// recorded.
	Endpoint  string `json:"endpoint"`
	Namespace string `json:"namespace"`
	Ingress   string `json:"ingress"`
	// TrustedProxyHops: the client is this many entries from the end of
	// X-Forwarded-For.
	TrustedProxyHops int32 `json:"trustedProxyHops,omitempty"`
}

// Config is the honey server's whole configuration: host -> path -> response.
type Config struct {
	Hosts map[string]map[string]Response `json:"hosts"`
}

// Each preset has several variants, and each also has optional sections
// ({{ if .Flag "x" }}): an install picks one deterministically from its
// seed. A fixed file layout would let anyone who has seen this project's
// decoys recognise them everywhere.
type preset struct {
	contentType string
	variants    []string
}

var presets = map[decoyv1.HoneyPreset]preset{
	"dotenv": {"text/plain", []string{
		// Laravel
		`APP_NAME={{ .Pick "app" "shop" "portal" "store" "partners" }}
APP_ENV=production
APP_KEY=base64:{{ .Get "APP_KEY" }}
APP_DEBUG=false
APP_URL=https://{{ .Pick "host" "shop" "portal" "www" }}.{{ .Get "DOMAIN" }}

LOG_CHANNEL=stack

DB_CONNECTION={{ .Pick "db" "pgsql" "mysql" }}
DB_HOST={{ .Get "DB_HOST" }}
DB_PORT={{ .Pick "dbport" "5432" "3306" }}
DB_DATABASE={{ .Pick "dbname" "shop" "app" "production" }}
DB_USERNAME={{ .Pick "dbuser" "svc_backup" "app_rw" "deploy" }}
DB_PASSWORD={{ .Get "DB_PASSWORD" }}
{{ if .Flag "redis" }}
REDIS_HOST={{ .Get "REDIS_HOST" }}
REDIS_PASSWORD={{ .Get "REDIS_PASSWORD" }}
REDIS_PORT=6379
{{ end }}
AWS_ACCESS_KEY_ID={{ .Get "AWS_ACCESS_KEY_ID" }}
AWS_SECRET_ACCESS_KEY={{ .Get "AWS_SECRET_ACCESS_KEY" }}
AWS_DEFAULT_REGION={{ .Pick "region" "eu-west-1" "us-east-1" "eu-central-1" "us-west-2" }}
AWS_BUCKET={{ .Pick "bucket" "backups" "uploads" "assets" }}-{{ .Get "SUFFIX" }}
{{ if .Flag "mail" }}
MAIL_MAILER=smtp
MAIL_HOST=smtp.{{ .Get "DOMAIN" }}
MAIL_USERNAME=no-reply@{{ .Get "DOMAIN" }}
MAIL_PASSWORD={{ .Get "MAIL_PASSWORD" }}
{{ end }}`,
		// Node / Express
		`NODE_ENV=production
PORT={{ .Pick "port" "3000" "8080" "8000" }}
SESSION_SECRET={{ .Get "SESSION_SECRET" }}
DATABASE_URL=postgres://{{ .Pick "dbuser" "svc_backup" "app_rw" "deploy" }}:{{ .Get "DB_PASSWORD" }}@{{ .Get "DB_HOST" }}:5432/{{ .Pick "dbname" "shop" "app" "production" }}
{{ if .Flag "redis" }}REDIS_URL=redis://:{{ .Get "REDIS_PASSWORD" }}@{{ .Get "REDIS_HOST" }}:6379/0
{{ end }}AWS_ACCESS_KEY_ID={{ .Get "AWS_ACCESS_KEY_ID" }}
AWS_SECRET_ACCESS_KEY={{ .Get "AWS_SECRET_ACCESS_KEY" }}
AWS_REGION={{ .Pick "region" "eu-west-1" "us-east-1" "eu-central-1" "us-west-2" }}
S3_BUCKET={{ .Pick "bucket" "backups" "uploads" "assets" }}-{{ .Get "SUFFIX" }}
{{ if .Flag "sentry" }}SENTRY_DSN=https://{{ .Get "SENTRY_KEY" }}@o{{ .Get "SENTRY_ORG" }}.ingest.sentry.io/{{ .Get "SENTRY_PROJECT" }}
{{ end }}JWT_SECRET={{ .Get "JWT_SECRET" }}
`,
		// Django
		`DJANGO_SETTINGS_MODULE={{ .Pick "app" "shop" "portal" "store" "partners" }}.settings.production
DJANGO_SECRET_KEY={{ .Get "DJANGO_SECRET_KEY" }}
DJANGO_DEBUG=False
DJANGO_ALLOWED_HOSTS=.{{ .Get "DOMAIN" }}
DATABASE_URL=postgres://{{ .Pick "dbuser" "svc_backup" "app_rw" "deploy" }}:{{ .Get "DB_PASSWORD" }}@{{ .Get "DB_HOST" }}:5432/{{ .Pick "dbname" "shop" "app" "production" }}
AWS_ACCESS_KEY_ID={{ .Get "AWS_ACCESS_KEY_ID" }}
AWS_SECRET_ACCESS_KEY={{ .Get "AWS_SECRET_ACCESS_KEY" }}
AWS_STORAGE_BUCKET_NAME={{ .Pick "bucket" "backups" "uploads" "assets" }}-{{ .Get "SUFFIX" }}
AWS_S3_REGION_NAME={{ .Pick "region" "eu-west-1" "us-east-1" "eu-central-1" "us-west-2" }}
{{ if .Flag "mail" }}EMAIL_HOST_PASSWORD={{ .Get "MAIL_PASSWORD" }}
{{ end }}{{ if .Flag "celery" }}CELERY_BROKER_URL=redis://:{{ .Get "REDIS_PASSWORD" }}@{{ .Get "REDIS_HOST" }}:6379/1
{{ end }}`,
	}},
	"git-config": {"text/plain", []string{
		`[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://{{ .Pick "gituser" "deploy-bot" "ci" "build" "release-bot" }}:{{ .Get "GIT_TOKEN" }}@{{ .Get "GIT_HOST" }}/{{ .Pick "org" "web" "platform" "apps" "eng" }}/{{ .Pick "app" "shop" "portal" "store" "partners" }}.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "{{ .Pick "branch" "main" "master" "production" "release" }}"]
	remote = origin
	merge = refs/heads/{{ .Pick "branch" "main" "master" "production" "release" }}
{{ if .Flag "gituser" }}[user]
	name = {{ .Pick "committer" "Build Bot" "CI" "Release Automation" }}
	email = {{ .Pick "gituser" "deploy-bot" "ci" "build" "release-bot" }}@{{ .Get "DOMAIN" }}
{{ end }}{{ if .Flag "lfs" }}[lfs]
	repositoryformatversion = 0
{{ end }}`,
	}},
	"actuator-env": {"application/vnd.spring-boot.actuator.v3+json", []string{
		`{"activeProfiles":["{{ .Pick "profile" "prod" "production" "live" }}"],"propertySources":[{"name":"systemEnvironment","properties":{
"SPRING_DATASOURCE_URL":{"value":"jdbc:postgresql://{{ .Get "DB_HOST" }}:5432/{{ .Pick "dbname" "shop" "app" "production" }}"},
"SPRING_DATASOURCE_USERNAME":{"value":"{{ .Pick "dbuser" "svc_backup" "app_rw" "deploy" }}"},
"SPRING_DATASOURCE_PASSWORD":{"value":"{{ .Get "DB_PASSWORD" }}"},
{{ if .Flag "redis" }}"SPRING_REDIS_PASSWORD":{"value":"{{ .Get "REDIS_PASSWORD" }}"},
{{ end }}"AWS_ACCESS_KEY_ID":{"value":"{{ .Get "AWS_ACCESS_KEY_ID" }}"},
"AWS_SECRET_ACCESS_KEY":{"value":"{{ .Get "AWS_SECRET_ACCESS_KEY" }}"},
"AWS_REGION":{"value":"{{ .Pick "region" "eu-west-1" "us-east-1" "eu-central-1" "us-west-2" }}"}}}]}
`,
	}},
	"aws-credentials": {"text/plain", []string{
		`[default]
aws_access_key_id = {{ .Get "AWS_ACCESS_KEY_ID" }}
aws_secret_access_key = {{ .Get "AWS_SECRET_ACCESS_KEY" }}
region = {{ .Pick "region" "eu-west-1" "us-east-1" "eu-central-1" "us-west-2" }}
{{ if .Flag "profile" }}
[{{ .Pick "profilename" "backup" "deploy" "prod" "terraform" }}]
aws_access_key_id = {{ .Get "AWS_ACCESS_KEY_ID" }}
aws_secret_access_key = {{ .Get "AWS_SECRET_ACCESS_KEY" }}
region = {{ .Pick "region" "eu-west-1" "us-east-1" "eu-central-1" "us-west-2" }}
{{ end }}`,
	}},
}

// Values fills template placeholders: from the credentials Secret when it
// has the key, otherwise with a plausible value derived from Seed, so the
// content is stable between reconciles.
type Values struct {
	Secret map[string][]byte
	Seed   string
}

func (v Values) hash(key string) []byte {
	mac := hmac.New(sha256.New, []byte(v.Seed))
	mac.Write([]byte(key))
	return mac.Sum(nil)
}

// Pick chooses one of options, the same one every time for this seed and
// key.
func (v Values) Pick(key string, options ...string) string {
	if len(options) == 0 {
		return ""
	}
	h := v.hash("pick/" + key)
	return options[int(h[0])%len(options)]
}

// Flag is a stable yes/no for this seed and name: optional sections.
func (v Values) Flag(name string) bool {
	return v.hash("flag/" + name)[0]%2 == 0
}

// Get returns the value for key.
func (v Values) Get(key string) string {
	if b, ok := v.Secret[key]; ok {
		return string(b)
	}
	sum := v.hash(key)
	b32 := strings.TrimRight(base32.StdEncoding.EncodeToString(sum), "=")
	switch {
	case strings.HasSuffix(key, "ACCESS_KEY_ID"):
		return "AKIA" + b32[:16]
	case strings.HasSuffix(key, "SECRET_ACCESS_KEY"):
		return base64.StdEncoding.EncodeToString(sum)[:40]
	case strings.HasSuffix(key, "_HOST"):
		// DB_HOST -> db-xxxxxx.internal, GIT_HOST -> git-xxxxxx.internal
		return strings.ToLower(strings.TrimSuffix(key, "_HOST")) + "-" + strings.ToLower(b32[:6]) + ".internal"
	case key == "GIT_TOKEN":
		return "ghp_" + strings.ToLower(b32[:36])
	case key == "DOMAIN":
		return v.Pick("domain", "corp.internal", "prod.internal", "internal.lan", "svc.internal")
	case key == "SUFFIX":
		return strings.ToLower(b32[:6])
	case strings.HasPrefix(key, "SENTRY_"):
		return fmt.Sprint(100000 + int(sum[0])<<8 + int(sum[1]))
	default:
		return strings.ToLower(b32[:32])
	}
}

// Render produces the response for one path.
func Render(p decoyv1.HoneyPath, v Values) (Response, error) {
	body, ctype := p.Content, p.ContentType
	if p.Preset != "" {
		pr, ok := presets[p.Preset]
		if !ok {
			return Response{}, fmt.Errorf("unknown preset %q", p.Preset)
		}
		body = pr.variants[int(v.hash("variant/" + string(p.Preset))[0])%len(pr.variants)]
		if ctype == "" {
			ctype = pr.contentType
		}
	}
	if ctype == "" {
		ctype = "text/plain"
	}
	tmpl, err := template.New(p.Path).Option("missingkey=error").Parse(body)
	if err != nil {
		return Response{}, fmt.Errorf("path %s: %w", p.Path, err)
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, v); err != nil {
		return Response{}, fmt.Errorf("path %s: %w", p.Path, err)
	}
	status := p.StatusCode
	if status == 0 {
		status = 200
	}
	return Response{Body: out.String(), ContentType: ctype, StatusCode: status, DelaySeconds: p.DelaySeconds}, nil
}
