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
| Network | Default deny. Ingress only from the ingress controller's namespace; egress only to DNS, PostgreSQL and Redis (namespace `data`), and https to public addresses (the delivery webhook and the breached-password service). The migration Job reaches PostgreSQL and DNS only. |
| Secrets | One Secret, mounted as files and read through `SDK_AUTH_*_FILE`. The server mounts only its own keys; the migration Job mounts only the owner role's database URL and the CA. No value is in a manifest. |
| Limits | 256Mi and 2 CPUs per replica, 4 concurrent password hashes ([Memory](#memory)). |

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
   (`rediss://user:password@host:6379/0`), `postgres_migrate_url` (the owner role), `webhook_url` and `SDK_AUTH_DELIVERY_WEBHOOK_SECRET`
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

`SDK_AUTH_TRUSTED_PROXY_HOPS` is how many entries from the right of
`X-Forwarded-For` hold the client. It is `1` here: the ingress controller is the
one proxy that writes the header, and it must write the **real client address**
as its entry. Two ways it goes wrong:

- A proxy or load balancer in front of the controller also appends, and the
  hops are raised to match. The server then looks past the entry the
  controller wrote, may find none, and **silently switches the per-network
  limits off**. Do not raise the hops; make the controller see the client
  instead.
- The controller sees the load balancer's address, not the client's. Every
  visitor then shares one rate-limit bucket and one noisy client locks out the
  rest.

Make the controller see the client, then keep the hops at `1`:

- `externalTrafficPolicy: Local` on the controller's Service (the client
  address survives the load balancer on most clouds), or
- the PROXY protocol on the load balancer and the controller
  (`use-proxy-protocol: "true"` in ingress-nginx), or
- the load balancer's own header: `use-forwarded-headers: "true"` and
  `proxy-real-ip-cidr` set to the load balancer's addresses only, so
  ingress-nginx takes the client from the header and rewrites it as one entry.

Check it: from outside, send two requests with different forged
`X-Forwarded-For` values to a test pod that echoes its headers behind the
same Ingress; both must arrive with your own address as the single entry.

## Database roles

Use two roles, so a bug in the server cannot change the schema, read files or
create roles. Create them once, as an administrator, **before** the first
migration:

```sql
CREATE ROLE sdk_auth_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '...';
CREATE ROLE sdk_auth_app   LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '...';
REVOKE ALL ON DATABASE sdk_auth FROM PUBLIC;
ALTER DATABASE sdk_auth OWNER TO sdk_auth_owner;
GRANT CONNECT ON DATABASE sdk_auth TO sdk_auth_app;
ALTER SCHEMA public OWNER TO sdk_auth_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sdk_auth_app;
ALTER DEFAULT PRIVILEGES FOR ROLE sdk_auth_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sdk_auth_app;
ALTER DEFAULT PRIVILEGES FOR ROLE sdk_auth_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO sdk_auth_app;
```

`postgres_migrate_url` is the owner role (only the migration Job mounts it) and
`postgres_url` the runtime role. The same SQL runs in the Compose template.
For Redis, give the server a user without the `@dangerous` commands and turn
the `default` user off: `user sdk_auth on >password ~* &* +@all -@dangerous`.

## Memory

The server hashes passwords with Argon2id, about 20 MiB per hash. Without an
explicit `SDK_AUTH_MAX_CONCURRENT_HASHES` it allows one hash per CPU of the
**node**, not of the pod's limit, so a burst of sign-ins with random emails on
a 16-CPU node needs 16 x 20 MiB on top of the base and the kernel kills the
pod (OOM) on every replica. The ConfigMap sets 4:

```
limit >= 1.5 x (base + hashes x 20 MiB) = 1.5 x (25 + 4 x 20) = 158 MiB  ->  256Mi
```

Measured with the same limits under Docker: about 24 MiB idle and a peak of
101 MiB during 64 concurrent wrong sign-ins, 0 restarts. For `n` hashes use
`1.5 x (25 + 20 n)`. Extra attempts wait for a slot and get 503 after
`SDK_AUTH_HASH_QUEUE_TIMEOUT_MS`. `limits.cpu: 2` matches: more hashes in
parallel than CPUs only queue. The HPA scales on CPU against the **request**.

## Adapting it

- **NodeLocal DNS.** With NodeLocal DNSCache, pods ask `169.254.20.10` rather than
  kube-dns, and the egress rule for DNS above blocks it: add an `ipBlock` for
  `169.254.20.10/32` on UDP and TCP 53.
- **Ingress namespace and database namespace** are the `ingress-nginx` and
  `data` labels in `networkpolicy.yaml`. For a managed database outside the
  cluster, replace that rule with an `ipBlock` of its addresses.
- **Secrets from a manager.** Replace the `secretGenerator` with External
  Secrets or the Secrets Store CSI driver that produces a Secret named
  `sdk-auth-secrets` with the same keys, and remove `secrets/` from the build.
- **Migrations.** The Job is removed ten minutes after it finishes, so each
  `kubectl apply` creates it again. If it is still there, delete it first
  (`kubectl -n sdk-auth delete job sdk-auth-migrate`).
- **Memory.** Change the limit with the hash count ([Memory](#memory)), and add
  headroom if you raise `SDK_AUTH_POSTGRES_MAX_CONNECTIONS`.

## Checking the manifests

```sh
kubectl kustomize . | kubeconform -strict -summary
```

`init-secrets.sh` must have run (the build reads `secrets/`). The result is
12 valid resources.
