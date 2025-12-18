# kube-apiserver OpenShift Certificate Management & Recovery Tool

This Go program provides comprehensive certificate health checking, expiration simulation, and recovery capabilities for OpenShift 4.x clusters.

## Overview

The program performs the following main functions:

1. **Certificate Health Check**: Scans all namespaces in the cluster to identify TLS certificates, their expiration dates, and health status
2. **Certificate Expiration Testing**: Creates expired certificates and updates cluster secrets to simulate certificate expiration scenarios
3. **CSR Approval**: Automatically approves pending Certificate Signing Requests for node bootstrapping
4. **Cluster Recovery**: Performs comprehensive cluster recovery following OpenShift 4.x best practices

## Features

### Certificate Health Check
- **Comprehensive Scanning**: Scans all namespaces for TLS certificates in Secrets and ConfigMaps
- **Chain Parsing**: Handles certificate chains (multiple certificates in one PEM file)
- **Expiration Analysis**: Identifies expired and expiring certificates (≤30 days)
- **Detailed Reporting**: Shows certificate subject, issuer, expiration dates, and age
- **Health Summary**: Provides overview of certificate health across the cluster
- **Visual Indicators**: Uses emojis and color coding for easy status identification

### Certificate Expiration Testing
- **Non-interactive Mode**: Use `-force-expire` for automated testing
- **Target Selection**: Choose specific certificates to expire:
  - `apiserver`: kube-apiserver serving certificates
  - `kubelet`: kubelet client/server certificates
  - `all`: All certificate types
- Updates serving certificates to break cluster access:
  - `localhost-serving-cert-certkey`
  - `service-network-serving-certkey`
  - `external-loadbalancer-serving-certkey`
  - `internal-loadbalancer-serving-certkey`
- **WARNING**: This will make the cluster API inaccessible!

### CSR Approval Automation
- **Bulk Approval**: Approve all pending Certificate Signing Requests
- **Node Bootstrap**: Essential for recovering nodes after certificate expiration
- **Continuous Monitoring**: Watch for new CSRs during recovery

### Cluster Recovery

#### Basic Recovery (`-recover`)
- Generate new valid TLS certificate signed by cluster CA
- Create Secret in `openshift-config` namespace
- Patch apiserver cluster configuration
- Wait for kube-apiserver pods to restart

#### Full Recovery (`-full-recovery`)
Follows OpenShift 4.x recovery procedures as documented in [Red Hat KB Article](https://access.redhat.com/solutions/5018231):
1. Approve all pending Certificate Signing Requests
2. Force certificate rotation (delete/regenerate secrets)
3. Generate and apply new API server certificate
4. Monitor for additional CSRs during recovery
5. Wait for API server pods to stabilize
6. Final CSR approval pass

## Usage

### Command Line Options

```
CERTIFICATE CHECKING OPTIONS:
  -kubeconfig string
        Path to kubeconfig file (default: KUBECONFIG env, ./workdir/auth/kubeconfig, or ~/.kube/config)
  -insecure-skip-tls-verify
        Skip TLS certificate verification (required when certificates are expired)

CERTIFICATE EXPIRATION OPTIONS (Testing):
  -force-expire
        Force certificate expiration without interactive prompt
  -expire-target string
        Target certificates to expire: apiserver, kubelet, all (default: apiserver)

RECOVERY OPTIONS:
  -recover
        Recover cluster by generating and applying new API server certificates
  -full-recovery
        Perform comprehensive cluster recovery (CSRs, certs, operators)
  -approve-csrs
        Approve all pending Certificate Signing Requests
  -cluster-name string
        Cluster name for recovery (default: sno)
  -base-domain string
        Base domain for recovery (required for -recover/-full-recovery)

HELP:
  -help, -h
        Show this help information
```

### Examples

```bash
# 1. Check certificate health
./go-csr -kubeconfig ./kubeconfig

# 2. Force expire API server certificates (testing)
./go-csr -force-expire -expire-target apiserver

# 3. Expire all certificates (API server + kubelet)
./go-csr -force-expire -expire-target all

# 4. Basic recovery (API server certificates only)
./go-csr -recover -base-domain example.com -insecure-skip-tls-verify

# 5. Full cluster recovery (recommended for production)
./go-csr -full-recovery -base-domain example.com -insecure-skip-tls-verify

# 6. Approve pending CSRs (node bootstrap recovery)
./go-csr -approve-csrs -insecure-skip-tls-verify

# 7. Recovery with specific cluster name
./go-csr -recover -cluster-name sno -base-domain frntdeu1.pop.starlinkisp.net \
         -kubeconfig ./workdir/auth/kubeconfig -insecure-skip-tls-verify
```

## Program Flow

### Certificate Health Check Mode (default)
1. Scans all namespaces for TLS certificates
2. Displays comprehensive health report:
   - Total number of certificates found
   - Valid, expiring soon (≤30 days), and expired certificates
   - Detailed information for certificates requiring attention
3. Interactive confirmation before certificate expiration (unless `-force-expire`)
4. If confirmed, applies expired certificates to target secrets

### Recovery Mode

#### Basic Recovery (`-recover`)
1. Generate valid certificate using cluster CA
2. Create/update Secret in `openshift-config`
3. Patch apiserver cluster configuration
4. Monitor pod restart (up to 15 minutes)

#### Full Recovery (`-full-recovery`)
```
╔══════════════════════════════════════════════════════════════╗
║         FULL CLUSTER CERTIFICATE RECOVERY                    ║
║  Following OpenShift 4.x Certificate Recovery Procedures     ║
║  Reference: https://access.redhat.com/solutions/5018231      ║
╚══════════════════════════════════════════════════════════════╝

━━━ STEP 1: Approving Pending Certificate Signing Requests ━━━
━━━ STEP 2: Forcing Certificate Rotation ━━━
━━━ STEP 3: Generating New API Server Certificate ━━━
━━━ STEP 4: Monitoring for Additional CSRs ━━━
━━━ STEP 5: Waiting for API Server Pods ━━━
━━━ STEP 6: Final CSR Approval Pass ━━━
```

## Certificate Details

### Expired Certificate (for testing)
- **Subject**: system:kube-apiserver
- **Validity**: 48 hours ago → 24 hours ago (expired)
- **Key Usage**: Key Encipherment, Digital Signature
- **Extended Key Usage**: Server Auth, Client Auth
- **IP Addresses**: 127.0.0.1, 192.168.1.133, 172.30.0.1
- **DNS Names**: kubernetes.*, api.*, api-int.*

### Recovery Certificate (valid)
- **Subject**: system:kube-apiserver
- **Validity**: Current time → 1 year
- **Signed by**: Cluster CA (extracted from signer secrets)
- **DNS Names**: api.<cluster>.<domain>, api-int.<cluster>.<domain>
- **IP Addresses**: 127.0.0.1, 172.30.0.1, cluster-specific IPs

## Recovery Process Details

### Important Notes

1. **TLS Verification**: When recovering with expired certificates, you **must** use `-insecure-skip-tls-verify`
2. **Cluster Admin**: Recovery requires cluster-admin permissions
3. **Backups**: Ensure proper backups before running recovery

### What the Recovery Does

1. **CSR Approval** (Full Recovery)
   - Lists all pending CSRs
   - Approves each with reason "KubectlApprove"
   - Essential for kubelet/node bootstrapping

2. **Certificate Rotation** (Full Recovery)
   - Deletes serving secrets to trigger operator regeneration
   - Allows OpenShift operators to create new certificates

3. **Certificate Generation**
   - Extracts signing CA from `openshift-kube-apiserver-operator` namespace
   - Generates new certificate with proper SANs
   - Creates complete certificate chain

4. **API Server Configuration**
   - Creates Secret in `openshift-config` namespace
   - Patches `apiserver.config.openshift.io/cluster` resource
   - Configures named certificates for API domains

5. **Pod Monitoring**
   - Watches `openshift-kube-apiserver` namespace
   - Waits for all pods to reach Ready state
   - Provides detailed diagnostics on failures

## Reference Documentation

This tool implements recovery procedures based on:
- [Red Hat Solution 5018231: OpenShift 4.x Certificate Rotation](https://access.redhat.com/solutions/5018231)
- OpenShift 4.x Certificate Management Best Practices
- Kubernetes Certificate Management APIs

## Security Warning

⚠️ **WARNING**: The certificate expiration feature will make your cluster's API inaccessible. Use only in test/lab environments with proper backups.

⚠️ **RECOVERY**: The recovery feature modifies critical cluster configurations. Ensure you have proper backups and cluster-admin permissions.

## Build & Run

```bash
# Build
cd go-csr
make build
# or
go build -o bin/go-csr ./cmd/go-csr/

# Run
./bin/go-csr -help

# Run with kubeconfig
./bin/go-csr -kubeconfig ./kubeconfig
```

## Dependencies

- Go 1.21+
- Kubernetes client-go library
- Access to OpenShift cluster with cluster-admin permissions
