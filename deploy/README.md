# ArchRig Console Deployment Guide

Hardened deployment configurations for Australian federal government self-hosting.

## Security Features

This deployment includes:

- **Rate limiting**: Per IP token bucket (100 req/s general, 10 req/s auth paths), lockout after repeated admin token failures
- **Audit logging**: Every state changing request (kill, resume, approve, deny, registry publish, ledger push, sign in, sign out) logged with principal, source IP, and outcome
- **Request limits**: 1 MB body size (configurable for ledger push), JSON depth 20, header and URL length limits, request timeouts, keep alive limits
- **Security headers**: Strict CSP with nonce (no inline script needed), HSTS when HTTPS, X-Content-Type-Options, Referrer-Policy no-referrer, Permissions-Policy, Cross-Origin-Opener-Policy, Cache-Control no-store on API responses
- **Session security**: Absolute (12 hour) and idle (30 minute) timeouts, `__Host-` cookie prefix when HTTPS
- **Demo mode safety**: Refuses to start if ARCHRIG_ADMIN_TOKEN or SSO is configured, prints loud warning
- **Container hardening**: Non root user (65532), read only root filesystem, no shell (distroless base), all capabilities dropped, no new privileges

## Docker Compose Deployment

Recommended for single server deployments. Includes Caddy for automatic TLS.

### Prerequisites

- Docker 20.10+
- Docker Compose 2.0+
- Domain name pointing to your server

### Setup

1. **Generate admin token**:
   ```bash
   mkdir -p secrets
   openssl rand -hex 32 > secrets/admin_token.txt
   chmod 600 secrets/admin_token.txt
   ```

2. **Configure Caddy**:
   Edit `Caddyfile` and replace `archrig.example.com` with your domain. Caddy will fetch a Let's Encrypt certificate automatically.

3. **Configure ArchRig**:
   Edit `docker-compose.yml` and set `ARCHRIG_PUBLIC_URL` to `https://your-domain.com`.

4. **Start services**:
   ```bash
   cd deploy
   docker-compose up -d
   ```

5. **Check logs**:
   ```bash
   docker-compose logs -f archrig
   ```

6. **Access dashboard**:
   Open `https://your-domain.com/dashboard` in your browser. Use the admin token from `secrets/admin_token.txt` for initial access.

### Configuration

The console reads `archrig.yaml` from the data directory (`/data/archrig.yaml`). It needs at least `org.name`, and `sso` settings if people sign in with your identity provider. Without SSO, set an admin token.

Environment variables in `docker-compose.yml`:

- `ARCHRIG_DATA`: Data directory (ledgers, keys, state)
- `ARCHRIG_PUBLIC_URL`: Public URL for OIDC redirect URIs
- `ARCHRIG_ADMIN_TOKEN_FILE`: Path to admin token secret (bootstrap access before SSO)
- `ARCHRIG_TRUSTED_PROXY`: set to `1` or `true` only when exactly one reverse proxy sits in front. The console then uses the last X-Forwarded-For entry (the one the proxy added) for audit records and rate limits.
- `NODE_OPTIONS`: Node heap size (default 512 MB, increase for many teams)

### SSO Configuration

Create a config file mounted at `/app/config.yaml`:

```yaml
org:
  name: "Your Department"
sso:
  issuer: "https://login.example.gov.au"
  client_id: "archrig-console"
  audience: "archrig-console"
  approver_groups: ["archrig-approvers", "admins"]
```

Restart after config changes:
```bash
docker-compose restart archrig
```

## Kubernetes Deployment

Recommended for high availability and scalability.

### Prerequisites

- Kubernetes 1.25+
- Ingress controller (nginx recommended)
- cert-manager for TLS certificates
- Persistent storage class

### Setup

1. **Review and edit `kubernetes.yaml`**:
   - Replace `REPLACE_WITH_SECURE_TOKEN` with a secure admin token
   - Update domain names (`archrig.example.gov.au`)
   - Configure SSO in ConfigMap
   - Adjust resource requests and limits for your cluster

2. **Create namespace and apply**:
   ```bash
   kubectl apply -f kubernetes.yaml
   ```

3. **Check deployment**:
   ```bash
   kubectl get pods -n archrig
   kubectl logs -n archrig -l app=archrig-console
   ```

4. **Access dashboard**:
   The Ingress creates a TLS endpoint at your configured domain.

### High Availability

The console runs as one replica on purpose. The audit ledger is a hash chained file with a single writer, and kill state and approvals live next to it, so two pods on the same volume would corrupt the chain. The manifest uses `replicas: 1` and the `Recreate` strategy. Availability comes from fast restarts (the pod starts in seconds) and backups of the volume. Agents fail closed while the console is unreachable, so plan upgrades in a maintenance window. Sign in sessions are in memory, so users sign in again after a restart.

### Security Context

Every container runs with:
- `runAsNonRoot: true`
- `readOnlyRootFilesystem: true`
- All capabilities dropped
- seccomp profile: RuntimeDefault
- No privilege escalation

### NetworkPolicy

The NetworkPolicy restricts:
- Ingress: Only from ingress controller to port 8040
- Egress: DNS (port 53), cluster internal (8040), HTTPS (443 for OIDC)

Adjust egress rules if your OIDC provider uses a different port.

## Air Gapped Installation

For disconnected environments:

1. **Build image on a connected machine**:
   ```bash
   docker build -t archrig-console:latest -f deploy/Dockerfile .
   docker save archrig-console:latest | gzip > archrig-console.tar.gz
   ```

2. **Transfer `archrig-console.tar.gz` to air gapped environment**.

3. **Load image**:
   ```bash
   docker load < archrig-console.tar.gz
   ```

4. **For Kubernetes**: Push image to your private registry and update `kubernetes.yaml` to reference it.

5. **Configure OIDC**: If your identity provider is internal, ensure the ArchRig container can reach it. Update NetworkPolicy egress rules if needed.

## Monitoring

Health check endpoint: `GET /healthz` returns `{"ok": true}` with status 200.

Prometheus metrics are not built in. Monitor:
- Health check availability
- Container restarts
- Audit ledger growth (filesystem size of `/data/state/.archrig/ledger.jsonl`)

## Backup

Back up the data volume regularly:

**Docker Compose**:
```bash
docker run --rm -v archrig_archrig-data:/data -v $(pwd):/backup alpine tar czf /backup/archrig-backup-$(date +%Y%m%d).tar.gz /data
```

**Kubernetes**:
```bash
kubectl exec -n archrig -it deployment/archrig-console -- tar czf - /data > archrig-backup-$(date +%Y%m%d).tar.gz
```

The data directory contains:
- Ledger entries (audit trail)
- Registry signing key
- Control state (kill switches, approvals)
- Agent tokens

## Troubleshooting

### Rate limit 429 errors

Increase capacity or refill rate in code (packages/core/src/server/hardening.ts DEFAULT_GENERAL_LIMIT).

### Session expires too fast

Increase SESSION_IDLE_MS or SESSION_ABSOLUTE_MS in packages/core/src/server/index.ts and rebuild.

### OIDC sign in fails

Check:
- `ARCHRIG_PUBLIC_URL` matches your OIDC redirect URI configuration
- Identity provider is reachable from the container
- Clock skew between container and IdP (ID tokens have exp claim)

### Demo mode warning

Demo mode refuses to start if `ARCHRIG_ADMIN_TOKEN` or SSO is configured. This prevents accidentally running demo mode on real data. Remove demo flag or remove credentials.

### Logs

**Docker Compose**:
```bash
docker-compose logs -f archrig
```

**Kubernetes**:
```bash
kubectl logs -n archrig -l app=archrig-console --tail=100 -f
```

## Scaling

**Horizontal**: Do not add replicas of one console. To split load, run one console per business unit, each with its own volume, or point teams at separate consoles.

**Vertical**: Increase memory and CPU limits. The default 512 MB heap is sufficient for 100 teams. Increase `NODE_OPTIONS=--max-old-space-size=` for more.

**Storage**: Ledger growth is ~1 KB per 10 agent decisions. 10 GB is sufficient for millions of decisions. Increase PVC size in `kubernetes.yaml` if needed.

## Support

This is a hardened government deployment. For questions:
- Check audit ledger: `/data/state/.archrig/ledger.jsonl`
- Review rate limiter state (in memory, not persisted)
- Check container logs for denied requests

No external dependencies are phoned home. All data stays in your infrastructure.
