package certificate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// CreateExpiredCertificate generates an expired certificate and private key
func CreateExpiredCertificate() ([]byte, []byte, error) {
	// Generate private key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate private key: %v", err)
	}

	// Create certificate template
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization:  []string{"system:kube-apiserver"},
			Country:       []string{"US"},
			Province:      []string{""},
			Locality:      []string{"San Francisco"},
			StreetAddress: []string{""},
			PostalCode:    []string{""},
		},
		NotBefore:   time.Now().Add(-48 * time.Hour), // Start 48 hours ago
		NotAfter:    time.Now().Add(-24 * time.Hour), // Expired 24 hours ago
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
			net.ParseIP("192.168.1.133"),
			net.ParseIP("172.30.0.1"), // Service network
		},
		DNSNames: []string{
			"kubernetes",
			"kubernetes.default",
			"kubernetes.default.svc",
			"kubernetes.default.svc.cluster.local",
			"api.sno.frntdeu1.pop.starlinkisp.net",
			"api-int.sno.frntdeu1.pop.starlinkisp.net",
		},
	}

	// Create certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create certificate: %v", err)
	}

	// Encode certificate to PEM
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	// Encode private key to PEM
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	return certPEM, keyPEM, nil
}

// UpdateServingCertificates updates kube-apiserver serving certificates with expired ones
func UpdateServingCertificates(clientset kubernetes.Interface, expiredCert, expiredKey []byte) (int, error) {
	servingSecrets := []string{
		"localhost-serving-cert-certkey",        // Localhost access
		"service-network-serving-certkey",       // Service network access
		"external-loadbalancer-serving-certkey", // External access
		"internal-loadbalancer-serving-certkey", // Internal load balancer access
	}

	successCount := 0
	for _, secretName := range servingSecrets {
		// Get the current serving secret
		secret, err := clientset.CoreV1().Secrets("openshift-kube-apiserver").Get(
			context.TODO(), secretName, metav1.GetOptions{})
		if err != nil {
			fmt.Printf("Warning: Failed to get secret %s: %v\n", secretName, err)
			continue
		}

		// Update the secret with expired certificate
		secret.Data["tls.crt"] = expiredCert
		secret.Data["tls.key"] = expiredKey

		// Update the secret in the cluster
		_, err = clientset.CoreV1().Secrets("openshift-kube-apiserver").Update(
			context.TODO(), secret, metav1.UpdateOptions{})
		if err != nil {
			fmt.Printf("Warning: Failed to update secret %s: %v\n", secretName, err)
			continue
		}

		fmt.Printf("✅ Successfully updated %s\n", secretName)
		successCount++
	}

	return successCount, nil
}

// CreateExpiredKubeletCertificate generates an expired kubelet client/server certificate
func CreateExpiredKubeletCertificate() ([]byte, []byte, error) {
	// Generate private key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate private key: %v", err)
	}

	// Create certificate template for kubelet
	template := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Organization: []string{"system:nodes"},
			CommonName:   "system:node:expired-node",
		},
		NotBefore:   time.Now().Add(-48 * time.Hour), // Start 48 hours ago
		NotAfter:    time.Now().Add(-24 * time.Hour), // Expired 24 hours ago
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
		},
		DNSNames: []string{
			"localhost",
		},
	}

	// Create certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create certificate: %v", err)
	}

	// Encode certificate to PEM
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	// Encode private key to PEM
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	return certPEM, keyPEM, nil
}

// UpdateKubeletCertificates updates kubelet-related certificates with expired ones
func UpdateKubeletCertificates(clientset kubernetes.Interface, expiredCert, expiredKey []byte) (int, error) {
	// Kubelet certificates are stored in various locations
	kubeletSecrets := map[string][]string{
		"openshift-kube-apiserver-operator": {
			"node-system-admin-client",
		},
		"openshift-kube-controller-manager": {
			"kube-controller-manager-client-cert-key",
		},
		"openshift-kube-scheduler": {
			"kube-scheduler-client-cert-key",
		},
	}

	successCount := 0
	for namespace, secrets := range kubeletSecrets {
		for _, secretName := range secrets {
			secret, err := clientset.CoreV1().Secrets(namespace).Get(
				context.TODO(), secretName, metav1.GetOptions{})
			if err != nil {
				fmt.Printf("Warning: Failed to get secret %s/%s: %v\n", namespace, secretName, err)
				continue
			}

			// Update the secret with expired certificate
			if _, ok := secret.Data["tls.crt"]; ok {
				secret.Data["tls.crt"] = expiredCert
				secret.Data["tls.key"] = expiredKey
			} else if _, ok := secret.Data["client.crt"]; ok {
				secret.Data["client.crt"] = expiredCert
				secret.Data["client.key"] = expiredKey
			} else {
				fmt.Printf("Warning: Unknown certificate format in %s/%s\n", namespace, secretName)
				continue
			}

			// Update the secret in the cluster
			_, err = clientset.CoreV1().Secrets(namespace).Update(
				context.TODO(), secret, metav1.UpdateOptions{})
			if err != nil {
				fmt.Printf("Warning: Failed to update secret %s/%s: %v\n", namespace, secretName, err)
				continue
			}

			fmt.Printf("✅ Successfully updated %s/%s\n", namespace, secretName)
			successCount++
		}
	}

	return successCount, nil
}

// DeleteAPIServerServingSecrets deletes the kube-apiserver serving secrets to trigger regeneration
func DeleteAPIServerServingSecrets(clientset kubernetes.Interface) (int, error) {
	servingSecrets := []string{
		"localhost-serving-cert-certkey",
		"service-network-serving-certkey",
		"external-loadbalancer-serving-certkey",
		"internal-loadbalancer-serving-certkey",
	}

	successCount := 0
	for _, secretName := range servingSecrets {
		err := clientset.CoreV1().Secrets("openshift-kube-apiserver").Delete(
			context.TODO(), secretName, metav1.DeleteOptions{})
		if err != nil {
			if strings.Contains(err.Error(), "not found") {
				fmt.Printf("  Secret %s already deleted\n", secretName)
				continue
			}
			fmt.Printf("Warning: Failed to delete secret %s: %v\n", secretName, err)
			continue
		}

		fmt.Printf("✅ Deleted secret %s (will be regenerated by operator)\n", secretName)
		successCount++
	}

	return successCount, nil
}
