# Production template: Kubernetes (kustomize)

`sdk-auth-server` as a Deployment with two or more replicas, a migration Job, a
Service, a PodDisruptionBudget, a HorizontalPodAutoscaler and NetworkPolicies,
in a namespace that enforces the **restricted** Pod Security Standard. For one
host with Docker Compose, see [`../production`](../production/README.md).

What it gives you:

| Part | How |
|---|---|
| Pod security | `runAsNonRoot` (65532), `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, no service account token, no service links. |
| Probes | startup and liveness on `/healthz`, readiness on `/readyz` (the store and Redis answer). A replica that loses its database leaves the Service; it is not restarted. |
| Availability | `maxUnavailable: 0` rolling updates, a spread constraint over nodes, a PodDisruptionBudget (`minAvailable: 1`), an HPA on CPU (2 to 6 replicas). |
| Network | Default deny. Ingress only from the ingress controller's namespace; egress only to DNS, PostgreSQL and Redis (namespace `data`), and https to public addresses (the delivery webhook and the breached-password service). |
| Secrets | One Secret mounted at `/run/secrets` and read through `SDK_AUTH_*_FILE`. No value is in a manifest. |

PostgreSQL and Redis are **not** deployed here. Use a managed service or an
operator, with TLS: the server refuses plaintext connections off loopback.
More than one replica needs Redis (shared rate limits and browser state).

## Deploy

1. Build the image from this repository's `Dockerfile`, push it to your
   registry, and set `images:` in `kustomization.yaml` to its name and digest.
2. Create the secrets (git-ignored) and the realm id:

   ```sh
   ./scripts/init-secrets.sh <your-image>   # keys, plus placeholders
   ```

   Then replace the placeholders in `secrets/`: `postgres_url`
   (`sslmode=verify-full&sslrootcert=/run/secrets/ca.pem`), `redis_url`
   (`rediss://`), `webhook_url` and `SDK_AUTH_DELIVERY_WEBHOOK_SECRET`
   (your mailer's receiver and its signing secret), and `ca.pem` (the CA of
   PostgreSQL and Redis; drop `SSL_CERT_FILE` and `sslrootcert=` with public
   CAs). Put the printed realm id and your origin in the `configMapGenerator`.
3. Look at what will be applied, then apply and migrate:

   ```sh
   kubectl kustomize . | less
   kubectl apply -k .
   kubectl -n sdk-auth wait --for=condition=complete job/sdk-auth-migrate --timeout=120s
   kubectl -n sdk-auth rollout status deploy/sdk-auth
   ```

4. Add an Ingress (or Gateway) for your host name that terminates TLS and
   forwards to Service `sdk-auth`, port 80. It lives in the ingress
   controller's configuration, not here, because it depends on the controller.

## Client addresses

`SDK_AUTH_TRUSTED_PROXY_HOPS` is the number of proxies that append to
`X-Forwarded-For` between the browser and the pod. With one ingress controller
that rewrites the header it is `1`. Add one for each cloud load balancer or CDN
in front that also appends, and make sure the one closest to the browser does
not trust a client-sent header. A wrong value lets a client pick the address
that rate limits are keyed on.

## Adapting it

- **Ingress namespace and database namespace** are the `ingress-nginx` and
  `data` labels in `networkpolicy.yaml`. For a managed database outside the
  cluster, replace that rule with an `ipBlock` of its addresses.
- **Secrets from a manager.** Replace the `secretGenerator` with External
  Secrets or the Secrets Store CSI driver that produces a Secret named
  `sdk-auth-secrets` with the same keys, and remove `secrets/` from the build.
- **Migrations.** The Job is removed ten minutes after it finishes, so each
  `kubectl apply` creates it again. If it is still there, delete it first
  (`kubectl -n sdk-auth delete job sdk-auth-migrate`).
- **Memory.** The limit is `256Mi`; raise it with the pool size
  (`SDK_AUTH_POSTGRES_MAX_CONNECTIONS`).

## Checking the manifests

```sh
kubectl kustomize . | kubeconform -strict -summary
```

`init-secrets.sh` must have run (the build reads `secrets/`). The result is
12 valid resources.
