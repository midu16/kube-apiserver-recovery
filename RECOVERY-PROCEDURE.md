# OpenShift 4.x Certificate Recovery Procedure

This document provides step-by-step procedures for recovering an OpenShift cluster from expired kube-apiserver certificates using the `oc` client.

**Reference:** [Red Hat Solution 5018231](https://access.redhat.com/solutions/5018231)

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Scenario A: API Server Accessible (Minor Certificate Issues)](#scenario-a-api-server-accessible)
3. [Scenario B: API Server Inaccessible (Complete Certificate Failure)](#scenario-b-api-server-inaccessible)
4. [Post-Recovery Verification](#post-recovery-verification)
5. [Troubleshooting](#troubleshooting)

---

## Prerequisites

### Required Tools
```bash
# Verify oc client is installed
oc version

# Verify openssl is available
openssl version

# Verify SSH access to nodes
ssh -V
```

### Required Information
- **Cluster Name**: e.g., `sno`
- **Base Domain**: e.g., `frntdeu1.pop.starlinkisp.net`
- **Node IP Address**: For SSH access when API is down
- **Kubeconfig Path**: e.g., `./kubeconfig`

### Export Variables
```bash
export KUBECONFIG=./kubeconfig
export CLUSTER_NAME=sno
export BASE_DOMAIN=frntdeu1.pop.starlinkisp.net
export API_DOMAIN=api.${CLUSTER_NAME}.${BASE_DOMAIN}
export NODE_IP=<YOUR_NODE_IP>
```

---

## Scenario A: API Server Accessible

Use this procedure when the API server is still accessible but certificates are expiring or you need to rotate them.

### Step 1: Check Current Certificate Status

```bash
# Check if API is accessible
oc --insecure-skip-tls-verify get nodes

# List all certificates in kube-apiserver namespace
oc get secrets -n openshift-kube-apiserver | grep -E "serving|certkey"

# Check specific certificate expiration
oc get secret localhost-serving-cert-certkey -n openshift-kube-apiserver -o jsonpath='{.data.tls\.crt}' | \
  base64 -d | openssl x509 -noout -dates

# Check all serving certificates
for secret in localhost-serving-cert-certkey service-network-serving-certkey \
              external-loadbalancer-serving-certkey internal-loadbalancer-serving-certkey; do
  echo "=== $secret ==="
  oc get secret $secret -n openshift-kube-apiserver -o jsonpath='{.data.tls\.crt}' 2>/dev/null | \
    base64 -d | openssl x509 -noout -dates 2>/dev/null || echo "Secret not found or invalid"
done
```

### Step 2: List and Approve Pending CSRs

```bash
# List all CSRs
oc get csr

# Approve all pending CSRs
oc get csr -o go-template='{{range .items}}{{if not .status}}{{.metadata.name}}{{"\n"}}{{end}}{{end}}' | \
  xargs -r oc adm certificate approve

# Or approve all CSRs at once
oc get csr -o name | xargs oc adm certificate approve
```

### Step 3: Generate New Certificate

```bash
# Create working directory
mkdir -p ~/cert-recovery && cd ~/cert-recovery

# Generate private key
openssl genrsa -out tls.key 2048

# Create certificate signing request config
cat > csr.conf <<EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
O = system:kube-apiserver
CN = api.${CLUSTER_NAME}.${BASE_DOMAIN}

[v3_req]
keyUsage = keyEncipherment, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = kubernetes
DNS.2 = kubernetes.default
DNS.3 = kubernetes.default.svc
DNS.4 = kubernetes.default.svc.cluster.local
DNS.5 = api.${CLUSTER_NAME}.${BASE_DOMAIN}
DNS.6 = api-int.${CLUSTER_NAME}.${BASE_DOMAIN}
IP.1 = 127.0.0.1
IP.2 = 172.30.0.1
EOF

# Generate CSR
openssl req -new -key tls.key -out tls.csr -config csr.conf
```

### Step 4: Get Cluster CA and Sign Certificate

```bash
# Extract CA certificate and key from cluster
oc get secret loadbalancer-serving-signer -n openshift-kube-apiserver-operator \
  -o jsonpath='{.data.tls\.crt}' | base64 -d > ca.crt

oc get secret loadbalancer-serving-signer -n openshift-kube-apiserver-operator \
  -o jsonpath='{.data.tls\.key}' | base64 -d > ca.key

# Sign the certificate (valid for 365 days)
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out tls.crt -days 365 -extensions v3_req -extfile csr.conf

# Create full chain
cat tls.crt ca.crt > fullchain.crt

# Verify the certificate
openssl x509 -in tls.crt -noout -text | head -30
```

### Step 5: Create Secret in openshift-config

```bash
# Define secret name
SECRET_NAME="recovery-api-$(date +%Y%m%d)-${CLUSTER_NAME}"

# Delete existing secret if present
oc delete secret ${SECRET_NAME} -n openshift-config --ignore-not-found

# Create new TLS secret
oc create secret tls ${SECRET_NAME} \
  --cert=fullchain.crt \
  --key=tls.key \
  -n openshift-config

# Verify secret was created
oc get secret ${SECRET_NAME} -n openshift-config
```

### Step 6: Patch API Server Configuration

```bash
# Check current apiserver configuration
oc get apiserver cluster -o yaml

# Patch apiserver to use new certificate for external API
oc patch apiserver cluster --type=merge -p "{
  \"spec\": {
    \"servingCerts\": {
      \"namedCertificates\": [
        {
          \"names\": [\"api.${CLUSTER_NAME}.${BASE_DOMAIN}\"],
          \"servingCertificate\": {
            \"name\": \"${SECRET_NAME}\"
          }
        },
        {
          \"names\": [\"api-int.${CLUSTER_NAME}.${BASE_DOMAIN}\"],
          \"servingCertificate\": {
            \"name\": \"${SECRET_NAME}\"
          }
        }
      ]
    }
  }
}"

# Verify the patch was applied
oc get apiserver cluster -o jsonpath='{.spec.servingCerts}' | jq .
```

### Step 7: Wait for API Server Pods to Restart

```bash
# Watch pod restarts
watch -n 5 'oc get pods -n openshift-kube-apiserver'

# Check pod status
oc get pods -n openshift-kube-apiserver -o wide

# Wait for all pods to be ready
oc wait --for=condition=Ready pods -l app=openshift-kube-apiserver \
  -n openshift-kube-apiserver --timeout=600s

# Check cluster operators
oc get co kube-apiserver
```

### Step 8: Final CSR Approval

```bash
# Approve any new CSRs that appeared during restart
oc get csr -o name | xargs oc adm certificate approve

# Verify nodes are ready
oc get nodes
```

---

## Scenario B: API Server Inaccessible

Use this procedure when the API server is completely inaccessible due to expired certificates.

### Step 1: Generate Self-Signed Recovery Certificate (Local Machine)

```bash
# Create working directory
mkdir -p ~/cert-recovery && cd ~/cert-recovery

# Generate CA key and certificate
openssl genrsa -out recovery-ca.key 2048
openssl req -x509 -new -nodes -key recovery-ca.key -sha256 -days 365 \
  -out recovery-ca.crt -subj "/CN=go-csr Recovery CA/O=go-csr-recovery-ca"

# Generate server key
openssl genrsa -out recovery-tls.key 2048

# Create certificate config
cat > recovery-csr.conf <<EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
O = system:kube-apiserver
CN = api.${CLUSTER_NAME}.${BASE_DOMAIN}

[v3_req]
keyUsage = keyEncipherment, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = kubernetes
DNS.2 = kubernetes.default
DNS.3 = kubernetes.default.svc
DNS.4 = kubernetes.default.svc.cluster.local
DNS.5 = api.${CLUSTER_NAME}.${BASE_DOMAIN}
DNS.6 = api-int.${CLUSTER_NAME}.${BASE_DOMAIN}
IP.1 = 127.0.0.1
IP.2 = 172.30.0.1
EOF

# Generate CSR and sign with recovery CA
openssl req -new -key recovery-tls.key -out recovery-tls.csr -config recovery-csr.conf
openssl x509 -req -in recovery-tls.csr -CA recovery-ca.crt -CAkey recovery-ca.key \
  -CAcreateserial -out recovery-tls.crt -days 365 -extensions v3_req -extfile recovery-csr.conf

# Verify certificate
openssl x509 -in recovery-tls.crt -noout -text | grep -A 1 "Subject Alternative Name"
```

### Step 2: Copy Certificates to Node

```bash
# Copy certificates to the node
scp recovery-tls.crt recovery-tls.key core@${NODE_IP}:/tmp/
```

### Step 3: SSH to Node and Backup Current Certificates

```bash
# SSH to the node
ssh core@${NODE_IP}

# Become root
sudo -i

# Create backup directory
BACKUP_DIR="/root/cert-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p ${BACKUP_DIR}

# Backup current certificates
cp -r /etc/kubernetes/static-pod-resources/kube-apiserver-certs ${BACKUP_DIR}/

echo "Backup created at: ${BACKUP_DIR}"
ls -la ${BACKUP_DIR}/
```

### Step 4: Apply Recovery Certificates on Node

```bash
# Still as root on the node
CERT_DIR="/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets"

# Update localhost serving cert
cp /tmp/recovery-tls.crt ${CERT_DIR}/localhost-serving-cert-certkey/tls.crt
cp /tmp/recovery-tls.key ${CERT_DIR}/localhost-serving-cert-certkey/tls.key

# Update service-network serving cert
cp /tmp/recovery-tls.crt ${CERT_DIR}/service-network-serving-certkey/tls.crt
cp /tmp/recovery-tls.key ${CERT_DIR}/service-network-serving-certkey/tls.key

# Update external-loadbalancer serving cert
cp /tmp/recovery-tls.crt ${CERT_DIR}/external-loadbalancer-serving-certkey/tls.crt
cp /tmp/recovery-tls.key ${CERT_DIR}/external-loadbalancer-serving-certkey/tls.key

# Update internal-loadbalancer serving cert
cp /tmp/recovery-tls.crt ${CERT_DIR}/internal-loadbalancer-serving-certkey/tls.crt
cp /tmp/recovery-tls.key ${CERT_DIR}/internal-loadbalancer-serving-certkey/tls.key

# Verify files were copied
ls -la ${CERT_DIR}/*/tls.*
```

### Step 5: Restart kube-apiserver on Node

```bash
# Move manifest to trigger restart
mv /etc/kubernetes/manifests/kube-apiserver-pod.yaml /tmp/

# Wait for pod to stop
sleep 30

# Check pod is stopped
crictl ps | grep kube-apiserver || echo "API server stopped"

# Restore manifest
mv /tmp/kube-apiserver-pod.yaml /etc/kubernetes/manifests/

# Wait for restart
sleep 60

# Verify API server is running
crictl ps | grep kube-apiserver
```

### Step 6: Test API Access from Node

```bash
# Set kubeconfig on node
export KUBECONFIG=/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets/node-kubeconfigs/localhost.kubeconfig

# Test with insecure flag (required because of self-signed cert)
oc get nodes --insecure-skip-tls-verify

# Check cluster status
oc get co --insecure-skip-tls-verify
```

### Step 7: Approve Pending CSRs from Node

```bash
# List pending CSRs
oc get csr --insecure-skip-tls-verify

# Approve all pending CSRs
oc get csr -o name --insecure-skip-tls-verify | \
  xargs oc adm certificate approve --insecure-skip-tls-verify

# Repeat until no more pending CSRs appear
sleep 30
oc get csr -o name --insecure-skip-tls-verify | \
  xargs oc adm certificate approve --insecure-skip-tls-verify
```

### Step 8: Exit Node and Run Proper Recovery (Local Machine)

```bash
# Exit from node
exit  # Exit root
exit  # Exit SSH

# Now run proper recovery with cluster CA
./bin/go-csr -recover \
  -base-domain ${BASE_DOMAIN} \
  -cluster-name ${CLUSTER_NAME} \
  -kubeconfig ${KUBECONFIG} \
  -insecure-skip-tls-verify
```

---

## Post-Recovery Verification

### Verify Node Status
```bash
oc get nodes
# Expected: All nodes should be Ready
```

### Verify Cluster Operators
```bash
oc get co
# Expected: All operators should be Available=True, Progressing=False, Degraded=False
```

### Verify Certificate Expiration
```bash
# Check new certificate expiration
oc get secret localhost-serving-cert-certkey -n openshift-kube-apiserver \
  -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -dates
```

### Verify API Server Pods
```bash
oc get pods -n openshift-kube-apiserver
# Expected: All pods Running and Ready

oc get pods -n openshift-kube-apiserver -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.phase}{"\n"}{end}'
```

### Verify API Server Configuration
```bash
oc get apiserver cluster -o yaml
# Check spec.servingCerts.namedCertificates
```

### Test API Connectivity
```bash
# Without insecure flag (should work after proper recovery)
oc get nodes

# Check API server health
curl -k https://api.${CLUSTER_NAME}.${BASE_DOMAIN}:6443/healthz
```

---

## Troubleshooting

### Issue: CSRs Keep Appearing

**Symptom:** New CSRs appear continuously after approval.

**Solution:**
```bash
# Approve CSRs multiple times with delays
for i in {1..5}; do
  echo "Approval pass $i..."
  oc get csr -o name | xargs oc adm certificate approve
  sleep 60
done
```

### Issue: Pods Stuck in Pending/CrashLoopBackOff

**Symptom:** kube-apiserver pods are not starting properly.

**Solution:**
```bash
# Check pod events
oc describe pod -n openshift-kube-apiserver -l app=openshift-kube-apiserver

# Check pod logs
oc logs -n openshift-kube-apiserver -l app=openshift-kube-apiserver --tail=100

# Force pod deletion (will be recreated)
oc delete pod -n openshift-kube-apiserver -l app=openshift-kube-apiserver
```

### Issue: Node Not Ready

**Symptom:** Node shows NotReady status after certificate recovery.

**Solution:**
```bash
# SSH to node and restart kubelet
ssh core@${NODE_IP}
sudo systemctl restart kubelet

# Check kubelet logs
sudo journalctl -u kubelet -f

# Approve any new CSRs
oc get csr -o name | xargs oc adm certificate approve
```

### Issue: Cannot SSH to Node

**Symptom:** SSH connection fails or times out.

**Solution:**
1. Check network connectivity to node
2. Verify SSH key is correct
3. Try connecting via console (IPMI, vSphere console, etc.)
4. Check if node is powered on

### Issue: API Server Still Shows Certificate Error

**Symptom:** `x509: certificate signed by unknown authority` error persists.

**Solution:**
```bash
# Use insecure flag temporarily
oc --insecure-skip-tls-verify get nodes

# Verify certificate was applied
oc --insecure-skip-tls-verify get apiserver cluster -o jsonpath='{.spec.servingCerts}'

# Force operator to reconcile
oc --insecure-skip-tls-verify delete pods -n openshift-kube-apiserver-operator --all
```

### Issue: Cluster Operators Degraded

**Symptom:** Cluster operators show Degraded=True.

**Solution:**
```bash
# Check specific operator status
oc get co <operator-name> -o yaml

# Check operator logs
oc logs -n openshift-<operator>-operator -l name=<operator>-operator

# Force operator pod restart
oc delete pod -n openshift-<operator>-operator -l name=<operator>-operator
```

---

## Quick Reference Commands

```bash
# Check certificate expiration
oc get secret <secret-name> -n <namespace> -o jsonpath='{.data.tls\.crt}' | \
  base64 -d | openssl x509 -noout -dates

# Approve all pending CSRs
oc get csr -o name | xargs oc adm certificate approve

# Force API server pod restart
oc delete pod -n openshift-kube-apiserver -l app=openshift-kube-apiserver

# Check API server health
curl -k https://api.${CLUSTER_NAME}.${BASE_DOMAIN}:6443/healthz

# View API server logs
oc logs -n openshift-kube-apiserver -l app=openshift-kube-apiserver --tail=100

# Check node kubelet status (from node)
sudo systemctl status kubelet
sudo journalctl -u kubelet --since "10 minutes ago"
```

---

## go-csr Tool Quick Reference

```bash
# Check certificate health
./bin/go-csr -kubeconfig ./kubeconfig

# Force expire certificates (testing only!)
./bin/go-csr -force-expire -expire-target apiserver -kubeconfig ./kubeconfig

# Recover with API accessible
./bin/go-csr -recover -base-domain ${BASE_DOMAIN} -insecure-skip-tls-verify

# Full recovery (API accessible)
./bin/go-csr -full-recovery -base-domain ${BASE_DOMAIN} -insecure-skip-tls-verify

# Full recovery (API inaccessible - generates files for manual SSH recovery)
./bin/go-csr -full-recovery -base-domain ${BASE_DOMAIN} -insecure-skip-tls-verify

# Approve all pending CSRs
./bin/go-csr -approve-csrs -insecure-skip-tls-verify
```

---

## Summary

| Scenario | API Status | Recovery Method |
|----------|-----------|-----------------|
| Certificate expiring soon | Accessible | Use `go-csr -recover` or manual oc commands |
| Certificate just expired | May work with `--insecure-skip-tls-verify` | Use `go-csr -full-recovery` |
| Complete API failure | Inaccessible | SSH to node + manual certificate replacement |

**Key Points:**
1. Always backup before making changes
2. Use `--insecure-skip-tls-verify` when certificates are expired
3. Approve CSRs multiple times during recovery
4. After emergency recovery with self-signed certs, run proper recovery with cluster CA
5. Verify all cluster operators are healthy after recovery

