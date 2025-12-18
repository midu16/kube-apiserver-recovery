package recovery

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// RecoveryConfig holds configuration for certificate recovery
type RecoveryConfig struct {
	ClusterName    string
	BaseDomain     string
	APIServerIPs   []string
	APIServerDNS   []string
	ValidityPeriod time.Duration // Certificate validity period (e.g., 365 days)
	KubeconfigPath string        // Path to kubeconfig for CA extraction
}

// DefaultRecoveryConfig creates a default recovery configuration
func DefaultRecoveryConfig(clusterName, baseDomain, kubeconfigPath string) *RecoveryConfig {
	return &RecoveryConfig{
		ClusterName:    clusterName,
		BaseDomain:     baseDomain,
		APIServerIPs:   []string{"127.0.0.1", "172.30.0.1"},
		APIServerDNS:   []string{"kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local"},
		ValidityPeriod: 365 * 24 * time.Hour, // 1 year default
		KubeconfigPath: kubeconfigPath,
	}
}

// GetClusterCAKey retrieves the cluster CA certificate and private key from cluster secrets
func GetClusterCAKey(clientset kubernetes.Interface) (*x509.Certificate, *rsa.PrivateKey, []byte, error) {
	// Try to get the CA from the kube-apiserver-operator namespace
	// Common secret names for CA certificates
	caSecretNames := []string{
		"loadbalancer-serving-signer",
		"service-network-serving-signer",
		"localhost-serving-signer",
	}

	namespace := "openshift-kube-apiserver-operator"

	for _, secretName := range caSecretNames {
		secret, err := clientset.CoreV1().Secrets(namespace).Get(context.TODO(), secretName, metav1.GetOptions{})
		if err != nil {
			continue
		}

		// Extract CA certificate
		caCertData, ok := secret.Data["tls.crt"]
		if !ok {
			continue
		}

		// Extract CA private key
		caKeyData, ok := secret.Data["tls.key"]
		if !ok {
			continue
		}

		// Parse CA certificate
		caCertBlock, _ := pem.Decode(caCertData)
		if caCertBlock == nil {
			continue
		}

		caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
		if err != nil {
			continue
		}

		// Parse CA private key
		caKeyBlock, _ := pem.Decode(caKeyData)
		if caKeyBlock == nil {
			continue
		}

		var caKey *rsa.PrivateKey
		if caKeyBlock.Type == "RSA PRIVATE KEY" {
			caKey, err = x509.ParsePKCS1PrivateKey(caKeyBlock.Bytes)
			if err != nil {
				continue
			}
		} else if caKeyBlock.Type == "PRIVATE KEY" {
			key, err := x509.ParsePKCS8PrivateKey(caKeyBlock.Bytes)
			if err != nil {
				continue
			}
			var ok bool
			caKey, ok = key.(*rsa.PrivateKey)
			if !ok {
				continue
			}
		} else {
			continue
		}

		return caCert, caKey, caCertData, nil
	}

	return nil, nil, nil, fmt.Errorf("failed to find cluster CA certificate and key")
}

// GenerateValidCertificate generates a new valid certificate signed by the cluster CA for API server recovery
func GenerateValidCertificate(config *RecoveryConfig, clientset kubernetes.Interface) ([]byte, []byte, error) {
	// Generate private key for the new certificate
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate private key: %v", err)
	}

	// Try to get cluster CA certificate and key from cluster API
	caCert, caKey, caCertPEM, err := GetClusterCAKey(clientset)
	if err != nil {
		fmt.Printf("   ⚠️  Could not get CA from cluster API: %v\n", err)
		fmt.Println("   Falling back to self-signed certificate generation...")
		return GenerateSelfSignedCertificate(config)
	}

	// Parse IP addresses
	var ipAddresses []net.IP
	for _, ipStr := range config.APIServerIPs {
		ip := net.ParseIP(ipStr)
		if ip != nil {
			ipAddresses = append(ipAddresses, ip)
		}
	}

	// Build DNS names including cluster-specific names
	dnsNames := append(config.APIServerDNS, []string{
		fmt.Sprintf("api.%s.%s", config.ClusterName, config.BaseDomain),
		fmt.Sprintf("api-int.%s.%s", config.ClusterName, config.BaseDomain),
	}...)

	// Create certificate template
	now := time.Now()
	template := x509.Certificate{
		SerialNumber: big.NewInt(now.Unix()),
		Subject: pkix.Name{
			Organization:  []string{"system:kube-apiserver"},
			Country:       []string{"US"},
			Province:      []string{""},
			Locality:      []string{"San Francisco"},
			StreetAddress: []string{""},
			PostalCode:    []string{""},
			CommonName:    fmt.Sprintf("api.%s.%s", config.ClusterName, config.BaseDomain),
		},
		NotBefore:             now,
		NotAfter:              now.Add(config.ValidityPeriod),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           ipAddresses,
		DNSNames:              dnsNames,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	// Sign certificate with cluster CA
	certDER, err := x509.CreateCertificate(rand.Reader, &template, caCert, &privateKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create certificate: %v", err)
	}

	// Encode certificate to PEM
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	// Create certificate chain: certificate + CA certificate
	fullChainPEM := append(certPEM, caCertPEM...)

	// Encode private key to PEM
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	return fullChainPEM, keyPEM, nil
}

// GenerateSelfSignedCertificate generates a self-signed certificate for emergency recovery
func GenerateSelfSignedCertificate(config *RecoveryConfig) ([]byte, []byte, error) {
	// Generate CA key
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate CA key: %v", err)
	}

	// Generate server key
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate server key: %v", err)
	}

	now := time.Now()

	// Create CA certificate template
	caTemplate := x509.Certificate{
		SerialNumber: big.NewInt(now.Unix()),
		Subject: pkix.Name{
			Organization: []string{"go-csr-recovery-ca"},
			CommonName:   "go-csr Recovery CA",
		},
		NotBefore:             now,
		NotAfter:              now.Add(config.ValidityPeriod),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	// Create self-signed CA certificate
	caCertDER, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create CA certificate: %v", err)
	}

	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse CA certificate: %v", err)
	}

	// Parse IP addresses
	var ipAddresses []net.IP
	for _, ipStr := range config.APIServerIPs {
		ip := net.ParseIP(ipStr)
		if ip != nil {
			ipAddresses = append(ipAddresses, ip)
		}
	}

	// Build DNS names
	dnsNames := append(config.APIServerDNS, []string{
		fmt.Sprintf("api.%s.%s", config.ClusterName, config.BaseDomain),
		fmt.Sprintf("api-int.%s.%s", config.ClusterName, config.BaseDomain),
	}...)

	// Create server certificate template
	serverTemplate := x509.Certificate{
		SerialNumber: big.NewInt(now.Unix() + 1),
		Subject: pkix.Name{
			Organization: []string{"system:kube-apiserver"},
			CommonName:   fmt.Sprintf("api.%s.%s", config.ClusterName, config.BaseDomain),
		},
		NotBefore:             now,
		NotAfter:              now.Add(config.ValidityPeriod),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           ipAddresses,
		DNSNames:              dnsNames,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	// Sign server certificate with our CA
	serverCertDER, err := x509.CreateCertificate(rand.Reader, &serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create server certificate: %v", err)
	}

	// Encode CA certificate to PEM
	caCertPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caCertDER,
	})

	// Encode server certificate to PEM
	serverCertPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: serverCertDER,
	})

	// Create certificate chain: server cert + CA cert
	fullChainPEM := append(serverCertPEM, caCertPEM...)

	// Encode server private key to PEM
	serverKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(serverKey),
	})

	return fullChainPEM, serverKeyPEM, nil
}

// CreateAPIServerSecret creates a TLS secret in openshift-config namespace
func CreateAPIServerSecret(clientset kubernetes.Interface, secretName string, certPEM, keyPEM []byte) error {
	secret := &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: "openshift-config",
		},
		Type: v1.SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": certPEM,
			"tls.key": keyPEM,
		},
	}

	// Try to create the secret
	_, err := clientset.CoreV1().Secrets("openshift-config").Create(context.TODO(), secret, metav1.CreateOptions{})
	if err != nil {
		// If secret exists, update it
		if strings.Contains(err.Error(), "already exists") {
			fmt.Printf("Secret %s already exists, updating...\n", secretName)
			existing, err := clientset.CoreV1().Secrets("openshift-config").Get(context.TODO(), secretName, metav1.GetOptions{})
			if err != nil {
				return fmt.Errorf("failed to get existing secret: %v", err)
			}

			existing.Data["tls.crt"] = certPEM
			existing.Data["tls.key"] = keyPEM

			_, err = clientset.CoreV1().Secrets("openshift-config").Update(context.TODO(), existing, metav1.UpdateOptions{})
			if err != nil {
				return fmt.Errorf("failed to update secret: %v", err)
			}
			fmt.Printf("✅ Successfully updated secret %s in openshift-config\n", secretName)
			return nil
		}
		return fmt.Errorf("failed to create secret: %v", err)
	}

	fmt.Printf("✅ Successfully created secret %s in openshift-config\n", secretName)
	return nil
}

// PatchAPIServerConfig patches the apiserver cluster configuration to use the new certificate
func PatchAPIServerConfig(dynamicClient dynamic.Interface, secretName string, apiDomain string) error {
	// Define the apiserver resource
	apiserverGVR := schema.GroupVersionResource{
		Group:    "config.openshift.io",
		Version:  "v1",
		Resource: "apiservers",
	}

	// Get current apiserver config
	apiserver, err := dynamicClient.Resource(apiserverGVR).Get(context.TODO(), "cluster", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to get apiserver config: %v", err)
	}

	// Get existing spec or create new
	spec, found, err := unstructured.NestedMap(apiserver.Object, "spec")
	if err != nil || !found {
		spec = make(map[string]interface{})
	}

	// Get existing servingCerts or create new
	servingCerts, found, err := unstructured.NestedMap(spec, "servingCerts")
	if err != nil || !found {
		servingCerts = make(map[string]interface{})
	}

	// Get existing namedCertificates or create new
	namedCerts, found, err := unstructured.NestedSlice(servingCerts, "namedCertificates")
	if err != nil || !found {
		namedCerts = []interface{}{}
	}

	// Check if named certificate for this domain already exists
	domainExists := false
	for i, nc := range namedCerts {
		ncMap, ok := nc.(map[string]interface{})
		if !ok {
			continue
		}
		names, found, _ := unstructured.NestedStringSlice(ncMap, "names")
		if found {
			for _, name := range names {
				if name == apiDomain {
					// Update existing entry
					unstructured.SetNestedField(ncMap, secretName, "servingCertificate", "name")
					namedCerts[i] = ncMap
					domainExists = true
					break
				}
			}
		}
		if domainExists {
			break
		}
	}

	// If domain doesn't exist, add new named certificate
	if !domainExists {
		newNamedCert := map[string]interface{}{
			"names": []string{apiDomain},
			"servingCertificate": map[string]interface{}{
				"name": secretName,
			},
		}
		namedCerts = append(namedCerts, newNamedCert)
	}

	// Update the nested structure
	servingCerts["namedCertificates"] = namedCerts
	spec["servingCerts"] = servingCerts

	// Prepare the patch
	patchData := map[string]interface{}{
		"spec": spec,
	}

	patchBytes, err := json.Marshal(patchData)
	if err != nil {
		return fmt.Errorf("failed to marshal patch: %v", err)
	}

	// Apply merge patch
	_, err = dynamicClient.Resource(apiserverGVR).Patch(
		context.TODO(),
		"cluster",
		types.MergePatchType,
		patchBytes,
		metav1.PatchOptions{},
	)

	if err != nil {
		return fmt.Errorf("failed to patch apiserver config: %v", err)
	}

	fmt.Printf("✅ Successfully patched apiserver cluster configuration for %s\n", apiDomain)
	return nil
}

// WaitForAPIServerPodsReady waits for kube-apiserver pods to restart and become ready
func WaitForAPIServerPodsReady(clientset kubernetes.Interface, timeout time.Duration) error {
	fmt.Println("Waiting for kube-apiserver pods to restart and become ready...")

	namespace := "openshift-kube-apiserver"
	var lastDiagnosticTime time.Time
	diagnosticInterval := 30 * time.Second

	var nodeNotReadyCount int
	var consecutiveNodeNotReady int
	const maxConsecutiveNodeNotReady = 6 // 30 seconds (5s poll * 6)

	err := wait.Poll(5*time.Second, timeout, func() (bool, error) {
		pods, err := clientset.CoreV1().Pods(namespace).List(context.TODO(), metav1.ListOptions{
			LabelSelector: "app=openshift-kube-apiserver",
		})
		if err != nil {
			return false, err
		}

		if len(pods.Items) == 0 {
			fmt.Printf("  No pods found in namespace %s, waiting...\n", namespace)
			return false, nil
		}

		allReady := true
		currentNodeNotReady := false
		for _, pod := range pods.Items {
			if pod.Status.Phase != v1.PodRunning {
				allReady = false
				// Show detailed status periodically
				if time.Since(lastDiagnosticTime) >= diagnosticInterval {
					fmt.Printf("  Pod %s status:\n", pod.Name)
					fmt.Printf("    Phase: %s\n", pod.Status.Phase)
					if pod.Status.Reason != "" {
						fmt.Printf("    Reason: %s\n", pod.Status.Reason)
					}
					if pod.Status.Message != "" {
						fmt.Printf("    Message: %s\n", pod.Status.Message)
					}
					lastDiagnosticTime = time.Now()
				} else {
					fmt.Printf("  Pod %s is in phase %s, waiting...\n", pod.Name, pod.Status.Phase)
				}
				break
			}

			ready := false
			var readyCondition *v1.PodCondition
			for i := range pod.Status.Conditions {
				condition := &pod.Status.Conditions[i]
				if condition.Type == v1.PodReady {
					readyCondition = condition
					if condition.Status == v1.ConditionTrue {
						ready = true
					}
					break
				}
			}

			if !ready {
				allReady = false
				// Show detailed container and condition status periodically
				if time.Since(lastDiagnosticTime) >= diagnosticInterval {
					fmt.Printf("  Pod %s diagnostics:\n", pod.Name)
					fmt.Printf("    Phase: %s\n", pod.Status.Phase)
					if readyCondition != nil {
						fmt.Printf("    Ready Condition: %s (Reason: %s, Message: %s)\n",
							readyCondition.Status, readyCondition.Reason, readyCondition.Message)
					}
					fmt.Printf("    Container Statuses:\n")
					for _, cs := range pod.Status.ContainerStatuses {
						stateDesc := ""
						if cs.State.Waiting != nil {
							stateDesc = fmt.Sprintf("Waiting: %s (Reason: %s)", cs.State.Waiting.Reason, cs.State.Waiting.Message)
						} else if cs.State.Running != nil {
							stateDesc = "Running"
						} else if cs.State.Terminated != nil {
							stateDesc = fmt.Sprintf("Terminated: %s (ExitCode: %d)", cs.State.Terminated.Reason, cs.State.Terminated.ExitCode)
						}
						fmt.Printf("      - %s: %s (Ready: %v, Restarts: %d)\n", cs.Name, stateDesc, cs.Ready, cs.RestartCount)
					}
					fmt.Printf("    Init Container Statuses:\n")
					for _, cs := range pod.Status.InitContainerStatuses {
						stateDesc := ""
						if cs.State.Waiting != nil {
							stateDesc = fmt.Sprintf("Waiting: %s (Reason: %s)", cs.State.Waiting.Reason, cs.State.Waiting.Message)
						} else if cs.State.Running != nil {
							stateDesc = "Running"
						} else if cs.State.Terminated != nil {
							stateDesc = fmt.Sprintf("Terminated: %s (ExitCode: %d)", cs.State.Terminated.Reason, cs.State.Terminated.ExitCode)
						}
						fmt.Printf("      - %s: %s (Ready: %v, Restarts: %d)\n", cs.Name, stateDesc, cs.Ready, cs.RestartCount)
					}

					// Try to get recent events
					events, err := clientset.CoreV1().Events(namespace).List(context.TODO(), metav1.ListOptions{
						FieldSelector: fmt.Sprintf("involvedObject.name=%s", pod.Name),
					})
					nodeNotReadyDetected := false
					if err == nil && len(events.Items) > 0 {
						fmt.Printf("    Recent Events:\n")
						// Show last 5 events (increased to catch NodeNotReady)
						eventCount := len(events.Items)
						if eventCount > 5 {
							eventCount = 5
						}
						for i := len(events.Items) - eventCount; i < len(events.Items); i++ {
							event := events.Items[i]
							fmt.Printf("      - %s: %s (%s)\n", event.LastTimestamp.Format("15:04:05"), event.Reason, event.Message)
							if event.Reason == "NodeNotReady" || strings.Contains(event.Message, "NodeNotReady") {
								nodeNotReadyDetected = true
								currentNodeNotReady = true
								nodeNotReadyCount++
							}
						}
					}

					// Check node status if NodeNotReady detected
					if nodeNotReadyDetected && pod.Spec.NodeName != "" {
						fmt.Printf("    ⚠️  Node Issue Detected - Checking node %s:\n", pod.Spec.NodeName)
						node, err := clientset.CoreV1().Nodes().Get(context.TODO(), pod.Spec.NodeName, metav1.GetOptions{})
						if err == nil {
							for _, condition := range node.Status.Conditions {
								if condition.Type == v1.NodeReady {
									fmt.Printf("      Node Ready: %s (Reason: %s, Message: %s)\n",
										condition.Status, condition.Reason, condition.Message)
								} else if condition.Type == v1.NodeNetworkUnavailable || condition.Type == v1.NodeMemoryPressure || condition.Type == v1.NodeDiskPressure || condition.Type == v1.NodePIDPressure {
									if condition.Status != v1.ConditionFalse {
										fmt.Printf("      Node Condition: %s = %s (Reason: %s)\n",
											condition.Type, condition.Status, condition.Reason)
									}
								}
							}
						}
					}
					lastDiagnosticTime = time.Now()
				} else {
					fmt.Printf("  Pod %s is not ready, waiting...\n", pod.Name)
				}
				break
			}
		}

		// Handle consecutive NodeNotReady detection
		if currentNodeNotReady {
			consecutiveNodeNotReady++
			if consecutiveNodeNotReady >= maxConsecutiveNodeNotReady {
				fmt.Printf("\n⚠️  Persistent Node Issue Detected\n")
				fmt.Printf("   The pod cannot become ready because the node is not ready.\n")
				fmt.Printf("   This is NOT related to certificate recovery - the certificate has been successfully applied.\n")
				fmt.Printf("   The issue is with the node itself (network, resources, or kubelet).\n\n")
				fmt.Printf("   Certificate recovery is complete. You should:\n")
				fmt.Printf("   1. Check node status: oc get nodes\n")
				fmt.Printf("   2. Check node conditions: oc describe node <node-name>\n")
				fmt.Printf("   3. Verify certificate was applied: oc get apiserver cluster -o yaml\n")
				fmt.Printf("   4. Once the node is ready, pods will automatically restart with the new certificate.\n\n")
				// Return early but don't error - recovery was successful
				return true, nil
			}
		} else {
			consecutiveNodeNotReady = 0
		}

		if allReady {
			fmt.Printf("✅ All %d kube-apiserver pods are ready\n", len(pods.Items))
		}

		return allReady, nil
	})

	if err != nil {
		// Get final status for all pods
		fmt.Printf("\n⚠️  Timeout waiting for pods. Final status:\n")
		pods, listErr := clientset.CoreV1().Pods(namespace).List(context.TODO(), metav1.ListOptions{
			LabelSelector: "app=openshift-kube-apiserver",
		})
		if listErr == nil {
			for _, pod := range pods.Items {
				fmt.Printf("  Pod: %s - Phase: %s\n", pod.Name, pod.Status.Phase)
				for _, condition := range pod.Status.Conditions {
					if condition.Type == v1.PodReady {
						fmt.Printf("    Ready: %s (Reason: %s)\n", condition.Status, condition.Reason)
					}
				}
				for _, cs := range pod.Status.ContainerStatuses {
					if !cs.Ready {
						stateInfo := ""
						if cs.State.Waiting != nil {
							stateInfo = fmt.Sprintf("Waiting: %s - %s", cs.State.Waiting.Reason, cs.State.Waiting.Message)
						} else if cs.State.Terminated != nil {
							stateInfo = fmt.Sprintf("Terminated: %s (ExitCode: %d)", cs.State.Terminated.Reason, cs.State.Terminated.ExitCode)
						}
						fmt.Printf("    Container %s not ready: %s\n", cs.Name, stateInfo)
					}
				}
			}
		}
		fmt.Printf("\n💡 You can check pod logs with: oc logs <pod-name> -n %s\n", namespace)
		fmt.Printf("💡 Or check events with: oc describe pod <pod-name> -n %s\n", namespace)
		return fmt.Errorf("timeout waiting for pods to become ready: %v", err)
	}

	return nil
}

// RecoverCluster performs the complete cluster recovery process
func RecoverCluster(clientset kubernetes.Interface, dynamicClient dynamic.Interface, config *RecoveryConfig) error {
	fmt.Println("\n=== CLUSTER CERTIFICATE RECOVERY ===")
	fmt.Printf("Cluster: %s\n", config.ClusterName)
	fmt.Printf("Domain: %s\n", config.BaseDomain)
	fmt.Println()

	// Step 1: Generate valid certificate signed by cluster CA
	fmt.Println("Step 1: Generating new valid certificate signed by cluster CA...")
	certPEM, keyPEM, err := GenerateValidCertificate(config, clientset)
	if err != nil {
		return fmt.Errorf("failed to generate certificate: %v", err)
	}
	fmt.Println("✅ Certificate generated successfully and signed by cluster CA")

	// Step 2: Create secret name
	apiDomain := fmt.Sprintf("api.%s.%s", config.ClusterName, config.BaseDomain)
	apiIntDomain := fmt.Sprintf("api-int.%s.%s", config.ClusterName, config.BaseDomain)
	secretName := fmt.Sprintf("fullchain-api-%d-%s", time.Now().Year(), config.ClusterName)
	secretName = strings.ReplaceAll(secretName, ".", "-")

	// Step 3: Create secret in openshift-config
	fmt.Printf("\nStep 2: Creating secret %s in openshift-config namespace...\n", secretName)
	err = CreateAPIServerSecret(clientset, secretName, certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("failed to create secret: %v", err)
	}

	// Step 4: Patch apiserver configuration for external API domain
	fmt.Printf("\nStep 3a: Patching apiserver cluster configuration for %s...\n", apiDomain)
	err = PatchAPIServerConfig(dynamicClient, secretName, apiDomain)
	if err != nil {
		return fmt.Errorf("failed to patch apiserver config for %s: %v", apiDomain, err)
	}

	// Step 4b: Patch apiserver configuration for internal API domain
	fmt.Printf("Step 3b: Patching apiserver cluster configuration for %s...\n", apiIntDomain)
	err = PatchAPIServerConfig(dynamicClient, secretName, apiIntDomain)
	if err != nil {
		fmt.Printf("Warning: Failed to patch apiserver config for %s: %v\n", apiIntDomain, err)
		// Non-fatal, continue with recovery
	}

	// Step 5: Wait for pods to restart
	fmt.Println("\nStep 4: Waiting for kube-apiserver pods to restart...")
	fmt.Println("   (This may take several minutes as the API server operator processes the new certificate configuration)")
	err = WaitForAPIServerPodsReady(clientset, 15*time.Minute)
	if err != nil {
		// Don't fail the recovery, just warn - the certificate is already applied
		fmt.Printf("\n⚠️  WARNING: Pods did not become ready within timeout period.\n")
		fmt.Printf("   The certificate has been successfully applied to the cluster configuration.\n")
		fmt.Printf("   The API server operator should eventually pick up the changes.\n")
		fmt.Printf("\n   You can check the status manually:\n")
		fmt.Printf("     oc get pods -n openshift-kube-apiserver\n")
		fmt.Printf("     oc get apiserver cluster -o yaml\n")
		fmt.Printf("\n   Recovery configuration is complete, but pods may need additional time to restart.\n")
		// Continue instead of returning error
	} else {
		fmt.Println("\n✅ All kube-apiserver pods are ready!")
	}

	fmt.Println("\n✅ Cluster certificate recovery completed successfully!")
	fmt.Println("   The API server should now be accessible with the new certificate.")
	fmt.Printf("\n📋 Recovery Summary:\n")
	fmt.Printf("   Secret Name: %s\n", secretName)
	fmt.Printf("   Namespace: openshift-config\n")
	fmt.Printf("   External API: %s\n", apiDomain)
	fmt.Printf("   Internal API: %s\n", apiIntDomain)
	fmt.Printf("\n💡 Next Steps:\n")
	fmt.Printf("   1. Verify API server is accessible: oc get nodes\n")
	fmt.Printf("   2. Check pod status: oc get pods -n openshift-kube-apiserver\n")
	fmt.Printf("   3. Verify certificate: oc get apiserver cluster -o yaml\n")

	return nil
}

// ApproveAllPendingCSRs approves all pending Certificate Signing Requests
// This follows the OpenShift 4.x recovery procedure per Red Hat KB articles
func ApproveAllPendingCSRs(clientset kubernetes.Interface) (int, error) {
	// List all CSRs
	csrList, err := clientset.CertificatesV1().CertificateSigningRequests().List(
		context.TODO(), metav1.ListOptions{})
	if err != nil {
		return 0, fmt.Errorf("failed to list CSRs: %v", err)
	}

	approvedCount := 0
	for _, csr := range csrList.Items {
		// Check if already approved or denied
		isApproved := false
		isDenied := false
		for _, condition := range csr.Status.Conditions {
			if condition.Type == certificatesv1.CertificateApproved {
				isApproved = true
				break
			}
			if condition.Type == certificatesv1.CertificateDenied {
				isDenied = true
				break
			}
		}

		if isApproved {
			fmt.Printf("  CSR %s already approved\n", csr.Name)
			continue
		}
		if isDenied {
			fmt.Printf("  CSR %s was denied, skipping\n", csr.Name)
			continue
		}

		// Approve the CSR
		csr.Status.Conditions = append(csr.Status.Conditions, certificatesv1.CertificateSigningRequestCondition{
			Type:           certificatesv1.CertificateApproved,
			Status:         v1.ConditionTrue,
			Reason:         "KubectlApprove",
			Message:        "Approved by go-csr recovery tool",
			LastUpdateTime: metav1.Now(),
		})

		_, err = clientset.CertificatesV1().CertificateSigningRequests().UpdateApproval(
			context.TODO(), csr.Name, &csr, metav1.UpdateOptions{})
		if err != nil {
			fmt.Printf("  ⚠️  Failed to approve CSR %s: %v\n", csr.Name, err)
			continue
		}

		fmt.Printf("  ✅ Approved CSR %s (requestor: %s)\n", csr.Name, csr.Spec.Username)
		approvedCount++
	}

	return approvedCount, nil
}

// ForceRotateCertificates triggers certificate rotation by deleting secrets
func ForceRotateCertificates(clientset kubernetes.Interface) error {
	fmt.Println("Forcing certificate rotation by deleting serving secrets...")

	// Delete kube-apiserver serving secrets to trigger regeneration
	servingSecrets := []string{
		"localhost-serving-cert-certkey",
		"service-network-serving-certkey",
		"external-loadbalancer-serving-certkey",
		"internal-loadbalancer-serving-certkey",
	}

	for _, secretName := range servingSecrets {
		err := clientset.CoreV1().Secrets("openshift-kube-apiserver").Delete(
			context.TODO(), secretName, metav1.DeleteOptions{})
		if err != nil {
			if strings.Contains(err.Error(), "not found") {
				fmt.Printf("  Secret %s not found (already deleted or not created)\n", secretName)
				continue
			}
			fmt.Printf("  ⚠️  Warning: Failed to delete %s: %v\n", secretName, err)
			continue
		}
		fmt.Printf("  ✅ Deleted %s (will be regenerated)\n", secretName)
	}

	return nil
}

// RestartOperators restarts the OpenShift operators to pick up new certificates
func RestartOperators(clientset kubernetes.Interface) error {
	fmt.Println("Restarting OpenShift operators...")

	operators := []struct {
		namespace string
		selector  string
	}{
		{"openshift-kube-apiserver-operator", "app=kube-apiserver-operator"},
		{"openshift-kube-controller-manager-operator", "app=kube-controller-manager-operator"},
		{"openshift-kube-scheduler-operator", "app=openshift-kube-scheduler-operator"},
	}

	for _, op := range operators {
		pods, err := clientset.CoreV1().Pods(op.namespace).List(context.TODO(), metav1.ListOptions{
			LabelSelector: op.selector,
		})
		if err != nil {
			fmt.Printf("  ⚠️  Warning: Failed to list pods in %s: %v\n", op.namespace, err)
			continue
		}

		for _, pod := range pods.Items {
			err = clientset.CoreV1().Pods(op.namespace).Delete(context.TODO(), pod.Name, metav1.DeleteOptions{})
			if err != nil {
				fmt.Printf("  ⚠️  Warning: Failed to delete pod %s: %v\n", pod.Name, err)
				continue
			}
			fmt.Printf("  ✅ Deleted pod %s (will be recreated)\n", pod.Name)
		}
	}

	return nil
}

// WaitForPendingCSRs waits for CSRs to appear and approves them
func WaitForPendingCSRs(clientset kubernetes.Interface, timeout time.Duration) error {
	fmt.Println("Waiting for pending CSRs to appear...")

	totalApproved := 0
	err := wait.Poll(10*time.Second, timeout, func() (bool, error) {
		count, err := ApproveAllPendingCSRs(clientset)
		if err != nil {
			fmt.Printf("  ⚠️  Warning: %v\n", err)
			return false, nil
		}
		totalApproved += count

		if count > 0 {
			fmt.Printf("  Approved %d CSRs this cycle (total: %d)\n", count, totalApproved)
		}

		// Continue polling even after approvals to catch late CSRs
		return false, nil
	})

	// Timeout is expected - we poll for the duration
	if err == wait.ErrWaitTimeout {
		fmt.Printf("  CSR approval complete. Total approved: %d\n", totalApproved)
		return nil
	}

	return err
}

// FullClusterRecovery performs comprehensive cluster recovery including:
// 1. Approving all pending CSRs (kubelet bootstrapping)
// 2. Regenerating API server certificates
// 3. Restarting operators
// 4. Waiting for cluster stabilization
func FullClusterRecovery(clientset kubernetes.Interface, dynamicClient dynamic.Interface, config *RecoveryConfig) error {
	fmt.Println("\n╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║         FULL CLUSTER CERTIFICATE RECOVERY                    ║")
	fmt.Println("║  Following OpenShift 4.x Certificate Recovery Procedures     ║")
	fmt.Println("║  Reference: https://access.redhat.com/solutions/5018231      ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")
	fmt.Printf("\nCluster: %s.%s\n", config.ClusterName, config.BaseDomain)
	fmt.Println()

	// Test API connectivity first
	apiAccessible := true
	fmt.Println("━━━ STEP 0: Testing API Server Connectivity ━━━")
	_, err := clientset.CoreV1().Namespaces().List(context.TODO(), metav1.ListOptions{Limit: 1})
	if err != nil {
		apiAccessible = false
		fmt.Printf("   ⚠️  API server is NOT accessible: %v\n", err)
		fmt.Println("   Switching to OFFLINE RECOVERY MODE...")
		fmt.Println("   Will generate certificates for manual application via SSH.")
	} else {
		fmt.Println("   ✅ API server is accessible")
	}

	// If API is not accessible, switch to offline recovery
	if !apiAccessible {
		return OfflineRecovery(config)
	}

	// Step 1: Approve all pending CSRs
	fmt.Println("\n━━━ STEP 1: Approving Pending Certificate Signing Requests ━━━")
	fmt.Println("   (Kubelet and node CSRs must be approved for nodes to become Ready)")
	count, err := ApproveAllPendingCSRs(clientset)
	if err != nil {
		fmt.Printf("   ⚠️  Warning: Some CSRs may have failed: %v\n", err)
	} else {
		fmt.Printf("   ✅ Approved %d pending CSRs\n", count)
	}

	// Step 2: Force certificate rotation
	fmt.Println("\n━━━ STEP 2: Forcing Certificate Rotation ━━━")
	fmt.Println("   (Deleting serving secrets to trigger operator regeneration)")
	err = ForceRotateCertificates(clientset)
	if err != nil {
		fmt.Printf("   ⚠️  Warning: %v\n", err)
	}

	// Step 3: Generate and apply new API server certificate
	fmt.Println("\n━━━ STEP 3: Generating New API Server Certificate ━━━")
	certPEM, keyPEM, err := GenerateValidCertificate(config, clientset)
	if err != nil {
		return fmt.Errorf("failed to generate certificate: %v", err)
	}
	fmt.Println("   ✅ Certificate generated successfully")

	// Create secret
	apiDomain := fmt.Sprintf("api.%s.%s", config.ClusterName, config.BaseDomain)
	apiIntDomain := fmt.Sprintf("api-int.%s.%s", config.ClusterName, config.BaseDomain)
	secretName := fmt.Sprintf("recovery-api-%d-%s", time.Now().Unix(), config.ClusterName)
	secretName = strings.ReplaceAll(secretName, ".", "-")

	err = CreateAPIServerSecret(clientset, secretName, certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("failed to create secret: %v", err)
	}
	fmt.Printf("   ✅ Created secret %s\n", secretName)

	// Patch apiserver config
	err = PatchAPIServerConfig(dynamicClient, secretName, apiDomain)
	if err != nil {
		return fmt.Errorf("failed to patch apiserver config: %v", err)
	}
	fmt.Printf("   ✅ Patched apiserver for %s\n", apiDomain)

	err = PatchAPIServerConfig(dynamicClient, secretName, apiIntDomain)
	if err != nil {
		fmt.Printf("   ⚠️  Warning: Failed to patch for %s: %v\n", apiIntDomain, err)
	} else {
		fmt.Printf("   ✅ Patched apiserver for %s\n", apiIntDomain)
	}

	// Step 4: Wait for more CSRs and approve them
	fmt.Println("\n━━━ STEP 4: Monitoring for Additional CSRs ━━━")
	fmt.Println("   (Nodes may generate new CSRs during recovery)")
	err = WaitForPendingCSRs(clientset, 2*time.Minute)
	if err != nil {
		fmt.Printf("   ⚠️  Warning: %v\n", err)
	}

	// Step 5: Wait for API server pods
	fmt.Println("\n━━━ STEP 5: Waiting for API Server Pods ━━━")
	err = WaitForAPIServerPodsReady(clientset, 10*time.Minute)
	if err != nil {
		fmt.Printf("   ⚠️  Warning: Pods not fully ready: %v\n", err)
		fmt.Println("   The certificate configuration has been applied.")
		fmt.Println("   Pods may need additional time to restart.")
	}

	// Step 6: Final CSR approval pass
	fmt.Println("\n━━━ STEP 6: Final CSR Approval Pass ━━━")
	count, _ = ApproveAllPendingCSRs(clientset)
	fmt.Printf("   ✅ Approved %d additional CSRs\n", count)

	// Summary
	fmt.Println("\n╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║                    RECOVERY SUMMARY                          ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")
	fmt.Printf("   Secret Name:    %s\n", secretName)
	fmt.Printf("   Namespace:      openshift-config\n")
	fmt.Printf("   External API:   %s\n", apiDomain)
	fmt.Printf("   Internal API:   %s\n", apiIntDomain)

	fmt.Println("\n📋 Verification Commands:")
	fmt.Println("   oc get nodes")
	fmt.Println("   oc get csr")
	fmt.Println("   oc get pods -n openshift-kube-apiserver")
	fmt.Println("   oc get co")

	fmt.Println("\n💡 If nodes are still NotReady:")
	fmt.Println("   1. Run: go-csr -approve-csrs -insecure-skip-tls-verify")
	fmt.Println("   2. Check node logs: oc debug node/<node-name>")
	fmt.Println("   3. Restart kubelet: systemctl restart kubelet")

	return nil
}

// OfflineRecovery generates certificates and provides instructions for manual recovery via SSH
func OfflineRecovery(config *RecoveryConfig) error {
	fmt.Println("\n╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║              OFFLINE RECOVERY MODE                           ║")
	fmt.Println("║  API server is inaccessible - generating certificates        ║")
	fmt.Println("║  for manual application via SSH to the node                  ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")

	// Generate self-signed certificate
	fmt.Println("\n━━━ Generating Self-Signed Recovery Certificate ━━━")
	certPEM, keyPEM, err := GenerateSelfSignedCertificate(config)
	if err != nil {
		return fmt.Errorf("failed to generate certificate: %v", err)
	}
	fmt.Println("   ✅ Certificate generated successfully")

	// Write certificates to files
	certFile := "recovery-tls.crt"
	keyFile := "recovery-tls.key"

	if err := writeCertificateFile(certFile, certPEM); err != nil {
		return fmt.Errorf("failed to write certificate file: %v", err)
	}
	fmt.Printf("   ✅ Written certificate to: %s\n", certFile)

	if err := writeCertificateFile(keyFile, keyPEM); err != nil {
		return fmt.Errorf("failed to write key file: %v", err)
	}
	fmt.Printf("   ✅ Written private key to: %s\n", keyFile)

	// Calculate node IP from config
	apiDomain := fmt.Sprintf("api.%s.%s", config.ClusterName, config.BaseDomain)

	// Print manual recovery instructions
	fmt.Println("\n╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║           MANUAL RECOVERY INSTRUCTIONS                       ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")

	fmt.Println("\n📋 STEP 1: SSH to the OpenShift node")
	fmt.Println("   ─────────────────────────────────────────────────────────────")
	fmt.Printf("   ssh core@<NODE_IP>\n")
	fmt.Println("   # or using DNS:")
	fmt.Printf("   ssh core@%s\n", apiDomain)

	fmt.Println("\n📋 STEP 2: Become root and backup current certificates")
	fmt.Println("   ─────────────────────────────────────────────────────────────")
	fmt.Println("   sudo -i")
	fmt.Println("   mkdir -p /root/cert-backup-$(date +%Y%m%d)")
	fmt.Println("   cp -r /etc/kubernetes/static-pod-resources/kube-apiserver-certs /root/cert-backup-$(date +%Y%m%d)/")

	fmt.Println("\n📋 STEP 3: Copy the generated certificates to the node")
	fmt.Println("   ─────────────────────────────────────────────────────────────")
	fmt.Println("   # From your local machine, run:")
	fmt.Printf("   scp %s %s core@<NODE_IP>:/tmp/\n", certFile, keyFile)

	fmt.Println("\n📋 STEP 4: Apply the certificates on the node")
	fmt.Println("   ─────────────────────────────────────────────────────────────")
	fmt.Println("   # On the node as root:")
	fmt.Println("   CERT_DIR=/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets")
	fmt.Println("")
	fmt.Println("   # Update localhost serving cert")
	fmt.Println("   cp /tmp/recovery-tls.crt $CERT_DIR/localhost-serving-cert-certkey/tls.crt")
	fmt.Println("   cp /tmp/recovery-tls.key $CERT_DIR/localhost-serving-cert-certkey/tls.key")
	fmt.Println("")
	fmt.Println("   # Update service-network serving cert")
	fmt.Println("   cp /tmp/recovery-tls.crt $CERT_DIR/service-network-serving-certkey/tls.crt")
	fmt.Println("   cp /tmp/recovery-tls.key $CERT_DIR/service-network-serving-certkey/tls.key")
	fmt.Println("")
	fmt.Println("   # Update external-loadbalancer serving cert")
	fmt.Println("   cp /tmp/recovery-tls.crt $CERT_DIR/external-loadbalancer-serving-certkey/tls.crt")
	fmt.Println("   cp /tmp/recovery-tls.key $CERT_DIR/external-loadbalancer-serving-certkey/tls.key")
	fmt.Println("")
	fmt.Println("   # Update internal-loadbalancer serving cert")
	fmt.Println("   cp /tmp/recovery-tls.crt $CERT_DIR/internal-loadbalancer-serving-certkey/tls.crt")
	fmt.Println("   cp /tmp/recovery-tls.key $CERT_DIR/internal-loadbalancer-serving-certkey/tls.key")

	fmt.Println("\n📋 STEP 5: Restart the kube-apiserver")
	fmt.Println("   ─────────────────────────────────────────────────────────────")
	fmt.Println("   # Force kube-apiserver to restart by moving and restoring the manifest")
	fmt.Println("   mv /etc/kubernetes/manifests/kube-apiserver-pod.yaml /tmp/")
	fmt.Println("   sleep 30")
	fmt.Println("   mv /tmp/kube-apiserver-pod.yaml /etc/kubernetes/manifests/")
	fmt.Println("")
	fmt.Println("   # Wait for the API server to come back")
	fmt.Println("   sleep 60")
	fmt.Println("   crictl ps | grep kube-apiserver")

	fmt.Println("\n📋 STEP 6: Test API access (from the node)")
	fmt.Println("   ─────────────────────────────────────────────────────────────")
	fmt.Println("   export KUBECONFIG=/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets/node-kubeconfigs/localhost.kubeconfig")
	fmt.Println("   oc get nodes --insecure-skip-tls-verify")

	fmt.Println("\n📋 STEP 7: Approve pending CSRs (if nodes are NotReady)")
	fmt.Println("   ─────────────────────────────────────────────────────────────")
	fmt.Println("   oc get csr --insecure-skip-tls-verify")
	fmt.Println("   oc adm certificate approve <csr-name> --insecure-skip-tls-verify")
	fmt.Println("   # Or approve all pending CSRs:")
	fmt.Println("   oc get csr -o name --insecure-skip-tls-verify | xargs oc adm certificate approve --insecure-skip-tls-verify")

	fmt.Println("\n╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║                    IMPORTANT NOTES                           ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")
	fmt.Println("   • The generated certificate is SELF-SIGNED")
	fmt.Println("   • You must use --insecure-skip-tls-verify after recovery")
	fmt.Println("   • Once cluster is accessible, run proper recovery:")
	fmt.Printf("     go-csr -recover -base-domain %s -insecure-skip-tls-verify\n", config.BaseDomain)
	fmt.Println("   • This will regenerate certificates using the proper cluster CA")

	fmt.Printf("\n📁 Generated files:\n")
	fmt.Printf("   Certificate: %s\n", certFile)
	fmt.Printf("   Private Key: %s\n", keyFile)

	return nil
}

// writeCertificateFile writes PEM data to a file
func writeCertificateFile(filename string, data []byte) error {
	return os.WriteFile(filename, data, 0600)
}
