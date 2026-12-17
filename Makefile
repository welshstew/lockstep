.PHONY: up up-k8s down test test-k8s test-openbao test-enterprise codify-check script-check e2e chart-check helm-test screenshots explainer scan scan-clean bump-base-images pin-scanner-images

up:            ## start the local stack
	podman compose up --build -d

up-k8s:        ## the stack plus a k3s cluster for Kubernetes auth
	podman compose --profile k8s up --build -d

down:
	podman compose --profile k8s --profile test --profile docs --profile e2e down

test:          ## backend test suite against the seeded Vaults
	podman compose --profile test run --rm --build tests

test-k8s:      ## tests including real Kubernetes auth logins (starts k3s if needed)
	podman compose --profile k8s up --build -d
	podman compose --profile test run --rm --build tests

codify-check:  ## what `config codify` writes must plan with nothing to change (real OpenTofu, real Vaults)
	podman compose up --build -d
	./scripts/codify-check.sh

script-check:  ## the apply.sh `policy export` / `promote` write, run with the real vault CLI, must leave nothing to promote
	podman compose up --build -d
	./scripts/script-check.sh

e2e:           ## browser end-to-end tests (Playwright) -> reports/e2e (junit + failure screenshots)
	podman compose up --build -d
	podman compose --profile e2e build e2e
	-@podman rm -f lockstep-e2e >/dev/null 2>&1; rm -rf reports/e2e
	@rc=0; podman compose --profile e2e run --name lockstep-e2e e2e || rc=$$?; \
	  mkdir -p reports/e2e && podman cp lockstep-e2e:/reports/. reports/e2e/ >/dev/null; \
	  podman rm -f lockstep-e2e >/dev/null; exit $$rc

test-openbao:  ## backend and browser tests with OpenBao 2.7 standing in for Vault B (then back to Vault B)
	podman compose --profile openbao up -d --wait openbao
	podman compose build seed  # app depends on the seed: build it first, or a stale seed image runs
	VAULT_B_HOST=openbao VAULT_B_BROWSER_URL=http://localhost:8210 podman compose up -d --build --force-recreate app
	VAULT_B_HOST=openbao podman compose run --rm --build seed
	@rc=0; VAULT_B_HOST=openbao podman compose --profile test run --rm --build --no-deps tests pytest -q -p no:cacheprovider \
	    --deselect tests/test_k8s_auth.py || rc=$$?; \
	  VAULT_B_HOST=openbao podman compose --profile e2e run --rm --build --no-deps e2e pytest -q -p no:cacheprovider tests \
	    -k "not kubernetes" || rc=$$?; \
	  podman compose up -d --force-recreate app && podman compose run --rm seed >/dev/null; exit $$rc

test-enterprise:  ## backend and browser tests with Vault Enterprise 2.2 standing in for Vault B (VAULT_LICENSE in .env)
	@grep -q '^VAULT_LICENSE=.' .env 2>/dev/null || { echo "Put a Vault Enterprise licence in .env as VAULT_LICENSE=… (docs/proposals/vault-enterprise.md)"; exit 2; }
	podman compose --profile enterprise up -d --wait vault-ent
	podman compose build seed  # app depends on the seed: build it first, or a stale seed image runs
	VAULT_B_HOST=vault-ent VAULT_B_BROWSER_URL=http://localhost:8202 podman compose up -d --build --force-recreate app
	VAULT_B_HOST=vault-ent podman compose run --rm --build seed
	@rc=0; VAULT_B_HOST=vault-ent podman compose --profile test run --rm --build --no-deps tests pytest -q -p no:cacheprovider \
	    --deselect tests/test_k8s_auth.py || rc=$$?; \
	  VAULT_B_HOST=vault-ent podman compose --profile e2e run --rm --build --no-deps e2e pytest -q -p no:cacheprovider tests \
	    -k "not kubernetes" || rc=$$?; \
	  podman compose up -d --force-recreate app && podman compose run --rm seed >/dev/null; exit $$rc

chart-check:   ## Helm chart: lint, render + Kubernetes schema validation, guard checks (no cluster)
	./scripts/chart-check.sh

helm-test:     ## install the Helm chart into the dev k3s cluster and test it for real
	./scripts/helm-test.sh

explainer:     ## the explainer video (reports/explainer): ElevenLabs narration (ELEVENLABS_API_KEY in .env) over the demo stack
	podman compose run --rm --build seed
	python3 scripts/make-explainer.py

screenshots:   ## regenerate docs/images (README screenshots) from the running app
	podman compose run --rm --build seed
	podman compose --profile docs run --rm --build screenshots   # --build: the script is baked into the image

scan:          ## security scan (Trivy image+fs, pip-audit, npm audit, bandit, gitleaks) -> reports/
	./scripts/scan.sh

scan-clean:
	rm -rf reports

bump-base-images: ## update pinned Red Hat Hardened Image digests to the latest builds
	./scripts/bump-base-images.sh

pin-scanner-images: ## re-pin scanner images in scan/versions.env to multi-arch index digests
	python3 scripts/pin-scanner-images.py
