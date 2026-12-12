# Storage and several instances

[← All docs](README.md)

## Storage

The account key and certificates are written to `StoragePath`, readable only by the current user: mode 0600/0700
on Linux and macOS, and on Windows an ACL limited to the current user, SYSTEM and Administrators.
**In a container, mount that folder as a volume**, or every restart orders a new certificate and you'll hit rate
limits. Accounts without a home folder (systemd `DynamicUser`, containers without `HOME`) must set `StoragePath`.

To keep them elsewhere (Key Vault, a database, blob storage), implement `IAcmeStore`: two methods, read and write
bytes by key, and optionally `DeleteAsync` to clean up challenge answers. Register it before `AddKestrelAcme`:

```csharp
builder.Services.AddSingleton<IAcmeStore, MyKeyVaultStore>();
```

## Several instances

Replicas of an app behind a load balancer share one certificate. When it's due, one replica takes a lock and
orders it; the others wait, then load it from the store, without a restart. The lock is held until the order
succeeds, retries included, so the replicas don't multiply failed attempts against the CA's rate limits, and until
the certificate is stored. Challenge answers go through the store too: the ordering replica publishes them once per
order and gives the others 2 s before the CA checks, and each replica reads them at most once a second, however many
requests arrive, so whichever replica the CA reaches can answer.

**On a shared volume** (NFSv4, SMB/Azure Files, EFS), point every replica's `StoragePath` at it. Nothing else to
configure: the lock is a file lock, released at once if the replica's process crashes, and by the file server
(about 90 s on NFSv4) if its whole node is lost. Don't set `DOTNET_SYSTEM_IO_DISABLEFILELOCKING`, which turns
file locks off.

**In Kubernetes**, without a shared volume, keep the state in the API server:

```csharp
builder.Services.AddKestrelAcme(builder.Configuration.GetSection("Acme"));
builder.Services.AddKestrelAcmeKubernetes(); // Secrets for storage, a Lease for the lock
```

Each value is a Secret of its own, named `kestrelacme-store-…`, and the lock is a Lease, renewed every 20 s while
held. A replica that can't renew it for 40 s (cut off from the API server) abandons its order; the others take
over only after 60 s without a renewal, so two replicas never order at once. It calls the API server directly with the pod's service
account, which needs this Role (and a RoleBinding to it):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: kestrelacme }
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs: [get, create, update, delete]
  - apiGroups: [coordination.k8s.io]
    resources: [leases]
    verbs: [get, create, update]
```

Set `o.Name` (up to 40 lowercase letters, digits and dashes) to keep two apps in one namespace apart. TLS still has to reach the pods: expose them through a
`LoadBalancer` Service or a TCP (passthrough) ingress, not one that terminates TLS.

**With a custom `IAcmeStore`**, also register an `IAcmeLock` backed by the same system (a database lock, a blob
lease). Without one, replicas don't coordinate, nothing is shared through your store, and a log line says so at the
first order. If your lock can expire while held, have its handle implement `IAcmeLockHandle`, so an order stops
when the lock is lost.

