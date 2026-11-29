IMG ?= decoy-operator:latest
VERSION ?= dev
CONTAINER_TOOL ?= podman
BIN := $(CURDIR)/bin
# Tools are built with the toolchain go.mod pins, so they understand its
# standard library.
GO_TOOLCHAIN := $(shell sed -n 's/^toolchain //p' go.mod)
TOOL_ENV := GOTOOLCHAIN=$(GO_TOOLCHAIN) GOBIN=$(BIN)

CONTROLLER_GEN_VERSION ?= v0.23.0
ENVTEST_RELEASE ?= release-0.25
STATICCHECK_VERSION ?= v0.8.2
GOVULNCHECK_VERSION ?= v1.10.0
# OpenShift 4.17 (the oldest supported: admission policies) is Kubernetes 1.30.
ENVTEST_VERSIONS ?= 1.30.x 1.37.x

.PHONY: all generate manifests verify-generated fmt vet lint vuln test test-race envtest check \
        build image image-bases render-check deploy undeploy rules openshift-e2e \
        kind-up kind-s3 kind-deploy kind-e2e kind-load kind-down docs-reference docs-build docs-serve

all: generate manifests check build

## ---- Code generation

$(BIN)/controller-gen:
	$(TOOL_ENV) go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_GEN_VERSION)

generate: $(BIN)/controller-gen ## Regenerate deepcopy code.
	$(BIN)/controller-gen object paths=./api/...

manifests: $(BIN)/controller-gen ## Regenerate the CRDs and ClusterRole.
	$(BIN)/controller-gen crd rbac:roleName=decoy-operator paths=./... \
		output:crd:artifacts:config=config/crd output:rbac:artifacts:config=config/rbac

verify-generated: generate manifests ## Fail if generated files are out of date (needs git).
	git diff --exit-code -- api config/crd config/rbac

## ---- Checks

fmt:
	@test -z "$$(gofmt -l api cmd internal test)" || { gofmt -l api cmd internal test; echo "run gofmt -w"; exit 1; }

vet:
	go vet ./...
	go vet -tags envtest ./...

$(BIN)/staticcheck:
	$(TOOL_ENV) go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)

lint: fmt vet $(BIN)/staticcheck
	$(BIN)/staticcheck ./...
	$(BIN)/staticcheck -tags envtest ./test/...

$(BIN)/govulncheck:
	$(TOOL_ENV) go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

vuln: $(BIN)/govulncheck ## Scan the built binary (what ships) for reachable vulnerabilities.
	CGO_ENABLED=0 go build -trimpath -o $(BIN)/manager-vuln ./cmd
	$(BIN)/govulncheck -mode=binary $(BIN)/manager-vuln

test:
	go test ./...

test-race:
	go test -race -count=1 ./...

$(BIN)/setup-envtest:
	$(TOOL_ENV) go install sigs.k8s.io/controller-runtime/tools/setup-envtest@$(ENVTEST_RELEASE)

envtest: $(BIN)/setup-envtest ## Against real kube-apiservers: CRD validation, RBAC, admission policies, webhook.
	@# Test the CRDs as kustomize renders them, which is how they are installed.
	@mkdir -p $(BIN)/envtest-crds && kubectl kustomize config/crd > $(BIN)/envtest-crds/crds.yaml
	@for v in $(ENVTEST_VERSIONS); do \
		echo "== Kubernetes $$v"; \
		KUBEBUILDER_ASSETS="$$($(BIN)/setup-envtest use $$v --bin-dir $(BIN)/k8s -p path)" \
		DECOY_CRD_DIR=$(BIN)/envtest-crds \
			go test -tags envtest -count=1 ./test/envtest/ || exit 1; \
	done

render-check: ## Render every kustomize install, including all components together.
	@for d in config/default config/injection config/openshift hack/render-check hack/kind/overlay; do \
		kubectl kustomize $$d > /dev/null || { echo "render failed: $$d"; exit 1; }; echo "rendered $$d"; \
	done

check: lint vuln test-race envtest render-check ## Everything that runs in CI except kind.

## ---- Build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-X main.version=$(VERSION)" -o $(BIN)/manager ./cmd

image: ## Production image (UBI, pinned by digest).
	$(CONTAINER_TOOL) build --build-arg VERSION=$(VERSION) -t $(IMG) -f Containerfile .

image-bases: ## Print the current digests of the UBI base images, for updating Containerfile.
	@for img in ubi9/go-toolset:9.9 ubi9/ubi-micro:9.9; do \
		printf "%-24s " $$img; skopeo inspect --no-tags docker://registry.access.redhat.com/$$img | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["Digest"], d["Created"][:10])'; \
	done

## ---- OpenShift

deploy: ## Full OpenShift install (set the image in config/openshift first).
	oc apply -k config/openshift

undeploy: ## Delete plants, baits and endpoints first so the operator can clean up.
	-oc delete clusterplants --all --wait
	-oc delete plants --all -A --wait
	-oc delete clusterbaits,honeyendpoints --all --wait
	oc delete -k config/openshift --ignore-not-found

rules: ## Print the generated Falco rules.
	@oc -n decoy-system get configmap decoy-falco-rules -o jsonpath='{.data.decoy_rules\.yaml}'

openshift-e2e: ## End-to-end test on a real OpenShift cluster (see hack/openshift/README.md).
	hack/openshift/e2e.sh

## ---- Local kind cluster with falco-operator and Falco

KIND ?= kind
KIND_CLUSTER ?= decoy
FALCO_OPERATOR_VERSION ?= v0.5.0
# ingress-nginx stands in for the OpenShift router on kind (test only: the
# project was retired in March 2026).
INGRESS_NGINX_VERSION ?= controller-v1.15.1
ifeq ($(CONTAINER_TOOL),podman)
export KIND_EXPERIMENTAL_PROVIDER ?= podman
endif

kind-up: ## Create the cluster, install falco-operator, the k8saudit Falco and ingress-nginx.
	@mkdir -p $(BIN)
	sed 's|__AUDIT_DIR__|$(CURDIR)/hack/kind/audit|' hack/kind/cluster.yaml.tmpl > $(BIN)/kind-cluster.yaml
	$(KIND) create cluster --name $(KIND_CLUSTER) --config $(BIN)/kind-cluster.yaml
	kubectl wait --for=condition=Ready nodes --all --timeout=180s
	kubectl create namespace falco-operator --dry-run=client -o yaml | kubectl apply -f -
	kubectl apply --server-side -f https://github.com/falcosecurity/falco-operator/releases/download/$(FALCO_OPERATOR_VERSION)/install.yaml
	kubectl -n falco-operator rollout status deploy/falco-operator --timeout=180s
	kubectl apply -f hack/kind/falco.yaml
	kubectl label node $(KIND_CLUSTER)-control-plane ingress-ready=true --overwrite
	kubectl apply -f https://raw.githubusercontent.com/kubernetes/ingress-nginx/$(INGRESS_NGINX_VERSION)/deploy/static/provider/kind/deploy.yaml
	# One nginx worker per CPU exceeds the process limit of a rootless podman node.
	kubectl -n ingress-nginx patch configmap ingress-nginx-controller --type=merge -p '{"data":{"worker-processes":"2"}}'
	kubectl -n ingress-nginx rollout restart deploy/ingress-nginx-controller
	kubectl -n ingress-nginx rollout status deploy/ingress-nginx-controller --timeout=240s
	$(MAKE) kind-s3

kind-s3: ## S3-compatible store for evidence archives (SeaweedFS), with the bucket "evidence".
	kubectl apply -f hack/kind/s3.yaml
	kubectl -n decoy-s3 rollout status deploy/s3 --timeout=180s
	hack/kind/s3-bucket.sh

kind-deploy: generate manifests ## Build the operator, load it into kind and deploy it.
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o $(BIN)/manager-static ./cmd
	$(CONTAINER_TOOL) build -q -t localhost/decoy-operator:dev -f hack/kind/Containerfile.dev .
	rm -f $(BIN)/decoy-operator-dev.tar && $(CONTAINER_TOOL) save localhost/decoy-operator:dev -o $(BIN)/decoy-operator-dev.tar
	$(KIND) load image-archive $(BIN)/decoy-operator-dev.tar --name $(KIND_CLUSTER)
	kubectl apply -k hack/kind/overlay
	hack/kind/webhook-cert.sh
	kubectl -n decoy-system rollout restart deploy/decoy-operator
	kubectl -n decoy-system rollout status deploy/decoy-operator --timeout=180s
	kubectl -n decoy-honey rollout restart deploy/decoy-honey
	kubectl -n decoy-honey rollout status deploy/decoy-honey --timeout=180s
	@# The audit forwarder runs beside Falco from the image just loaded.
	kubectl -n falco-audit delete pod -l app.kubernetes.io/instance=falco --ignore-not-found
	kubectl -n falco-audit rollout status ds/falco --timeout=240s

kind-e2e: ## Exploit a pod, use the planted token, scan the honey paths; assert alerts, attribution, quarantine.
	hack/kind/e2e.sh

kind-load: ## Bursts of alerts at the receiver; fails on errors, timeouts or lost alerts.
	hack/kind/load-test.sh

kind-down:
	$(KIND) delete cluster --name $(KIND_CLUSTER)

## ---- Documentation site (docs/, mkdocs.yml)

DOCS_VENV := $(BIN)/docs-venv

$(DOCS_VENV): hack/docs-requirements.txt
	python3 -m venv $(DOCS_VENV)
	$(DOCS_VENV)/bin/pip install -q -r hack/docs-requirements.txt
	touch $(DOCS_VENV)

docs-reference: build $(DOCS_VENV) ## Regenerate the API and flag reference pages.
	$(DOCS_VENV)/bin/python hack/gen-reference-docs.py $(BIN)/manager

docs-build: docs-reference ## Strict build of the site into site/; fails on broken links.
	NO_MKDOCS_2_WARNING=1 $(DOCS_VENV)/bin/mkdocs build --strict

docs-serve: docs-reference ## Live preview on http://127.0.0.1:8000.
	NO_MKDOCS_2_WARNING=1 $(DOCS_VENV)/bin/mkdocs serve
