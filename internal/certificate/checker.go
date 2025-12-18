package certificate

import (
	"context"
	"fmt"
	"time"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"go-csr/pkg/types"
)

// CheckAllCertificates scans all namespaces for TLS secrets, ConfigMaps, and certificates
func CheckAllCertificates(clientset kubernetes.Interface) (*types.CertificateStatus, error) {
	status := &types.CertificateStatus{
		Certificates: []types.CertificateInfo{},
	}

	// Get all namespaces
	namespaces, err := clientset.CoreV1().Namespaces().List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list namespaces: %v", err)
	}

	fmt.Printf("Scanning %d namespaces for certificates...\n", len(namespaces.Items))

	// Scan each namespace for TLS secrets and ConfigMaps
	for _, ns := range namespaces.Items {
		// Check Secrets
		secrets, err := clientset.CoreV1().Secrets(ns.Name).List(context.TODO(), metav1.ListOptions{})
		if err != nil {
			fmt.Printf("Warning: Failed to list secrets in namespace %s: %v\n", ns.Name, err)
		} else {
			for _, secret := range secrets.Items {
				if secret.Type == v1.SecretTypeTLS || secret.Type == v1.SecretTypeOpaque {
					certInfos := ParseCertificatesFromSecret(&secret)
					status.Certificates = append(status.Certificates, certInfos...)
				}
			}
		}

		// Check ConfigMaps for certificates
		configMaps, err := clientset.CoreV1().ConfigMaps(ns.Name).List(context.TODO(), metav1.ListOptions{})
		if err != nil {
			fmt.Printf("Warning: Failed to list ConfigMaps in namespace %s: %v\n", ns.Name, err)
		} else {
			for _, cm := range configMaps.Items {
				certInfos := ParseCertificatesFromConfigMap(&cm)
				status.Certificates = append(status.Certificates, certInfos...)
			}
		}
	}

	// Calculate statistics
	status.TotalCertificates = len(status.Certificates)
	now := time.Now()

	for i := range status.Certificates {
		cert := &status.Certificates[i]
		cert.IsExpired = cert.NotAfter.Before(now)
		cert.DaysUntilExp = int(cert.NotAfter.Sub(now).Hours() / 24)
		cert.Age = int(now.Sub(cert.NotBefore).Hours() / 24)

		if cert.IsExpired {
			status.ExpiredCertificates++
		} else if cert.DaysUntilExp <= 30 {
			status.ExpiringSoonCertificates++
		} else {
			status.ValidCertificates++
		}
	}

	return status, nil
}
