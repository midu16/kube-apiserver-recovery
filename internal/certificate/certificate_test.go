package certificate

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestCreateExpiredCertificate(t *testing.T) {
	certPEM, keyPEM, err := CreateExpiredCertificate()
	if err != nil {
		t.Fatalf("CreateExpiredCertificate() error = %v", err)
	}

	if len(certPEM) == 0 {
		t.Error("CreateExpiredCertificate() certPEM is empty")
	}

	if len(keyPEM) == 0 {
		t.Error("CreateExpiredCertificate() keyPEM is empty")
	}

	// Verify certificate is PEM encoded
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Error("CreateExpiredCertificate() certPEM is not valid PEM")
	}

	// Parse and verify certificate is expired
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("Failed to parse certificate: %v", err)
	}

	if !cert.NotAfter.Before(time.Now()) {
		t.Error("CreateExpiredCertificate() certificate is not expired")
	}

	// Verify private key is PEM encoded
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		t.Error("CreateExpiredCertificate() keyPEM is not valid PEM")
	}
}

func TestParseCertificatesFromSecret(t *testing.T) {
	// Create a test certificate
	validCert := generateTestCertificate(t)

	tests := []struct {
		name    string
		secret  *v1.Secret
		wantLen int
	}{
		{
			name: "TLS secret with tls.crt",
			secret: &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-secret",
					Namespace: "test-ns",
				},
				Type: v1.SecretTypeTLS,
				Data: map[string][]byte{
					"tls.crt": validCert,
					"tls.key": []byte("test-key"),
				},
			},
			wantLen: 1,
		},
		{
			name: "Opaque secret with cert",
			secret: &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-secret",
					Namespace: "test-ns",
				},
				Type: v1.SecretTypeOpaque,
				Data: map[string][]byte{
					"cert": validCert,
				},
			},
			wantLen: 1,
		},
		{
			name: "Secret with ca.crt",
			secret: &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-secret",
					Namespace: "test-ns",
				},
				Type: v1.SecretTypeOpaque,
				Data: map[string][]byte{
					"ca.crt": validCert,
				},
			},
			wantLen: 1,
		},
		{
			name: "Secret with no certificate data",
			secret: &v1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-secret",
					Namespace: "test-ns",
				},
				Type: v1.SecretTypeOpaque,
				Data: map[string][]byte{
					"other": []byte("data"),
				},
			},
			wantLen: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseCertificatesFromSecret(tt.secret)
			if len(got) != tt.wantLen {
				t.Errorf("ParseCertificatesFromSecret() len = %v, want %v", len(got), tt.wantLen)
			}

			if len(got) > 0 {
				if got[0].Namespace != tt.secret.Namespace {
					t.Errorf("ParseCertificatesFromSecret() Namespace = %v, want %v", got[0].Namespace, tt.secret.Namespace)
				}
				if got[0].Name != tt.secret.Name {
					t.Errorf("ParseCertificatesFromSecret() Name = %v, want %v", got[0].Name, tt.secret.Name)
				}
			}
		})
	}
}

func TestParseCertificatesFromConfigMap(t *testing.T) {
	validCert := generateTestCertificate(t)

	tests := []struct {
		name      string
		configMap *v1.ConfigMap
		wantLen   int
	}{
		{
			name: "ConfigMap with cert field",
			configMap: &v1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-cm",
					Namespace: "test-ns",
				},
				Data: map[string]string{
					"cert": string(validCert),
				},
			},
			wantLen: 1,
		},
		{
			name: "ConfigMap with ca field",
			configMap: &v1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-cm",
					Namespace: "test-ns",
				},
				Data: map[string]string{
					"ca": string(validCert),
				},
			},
			wantLen: 1,
		},
		{
			name: "ConfigMap with no certificate fields",
			configMap: &v1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-cm",
					Namespace: "test-ns",
				},
				Data: map[string]string{
					"other": "data",
				},
			},
			wantLen: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseCertificatesFromConfigMap(tt.configMap)
			if len(got) != tt.wantLen {
				t.Errorf("ParseCertificatesFromConfigMap() len = %v, want %v", len(got), tt.wantLen)
			}
		})
	}
}

func TestCheckAllCertificates(t *testing.T) {
	validCert := generateTestCertificate(t)

	// Create fake Kubernetes client
	clientset := fake.NewSimpleClientset()

	// Create test namespace
	_, err := clientset.CoreV1().Namespaces().Create(nil, &v1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-ns",
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Failed to create namespace: %v", err)
	}

	// Create test secret with certificate
	_, err = clientset.CoreV1().Secrets("test-ns").Create(nil, &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-secret",
			Namespace: "test-ns",
		},
		Type: v1.SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": validCert,
			"tls.key": []byte("test-key"),
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Failed to create secret: %v", err)
	}

	status, err := CheckAllCertificates(clientset)
	if err != nil {
		t.Fatalf("CheckAllCertificates() error = %v", err)
	}

	if status.TotalCertificates == 0 {
		t.Error("CheckAllCertificates() found no certificates")
	}

	// Verify certificate was parsed
	found := false
	for _, cert := range status.Certificates {
		if cert.Namespace == "test-ns" && cert.Name == "test-secret" {
			found = true
			break
		}
	}

	if !found {
		t.Error("CheckAllCertificates() did not find test certificate")
	}
}

func TestUpdateServingCertificates(t *testing.T) {
	validCert := generateTestCertificate(t)
	testKey := []byte("test-key")

	// Create fake Kubernetes client
	clientset := fake.NewSimpleClientset()

	// Create openshift-kube-apiserver namespace
	_, err := clientset.CoreV1().Namespaces().Create(nil, &v1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "openshift-kube-apiserver",
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Failed to create namespace: %v", err)
	}

	// Create test secret
	secretName := "localhost-serving-cert-certkey"
	_, err = clientset.CoreV1().Secrets("openshift-kube-apiserver").Create(nil, &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: "openshift-kube-apiserver",
		},
		Type: v1.SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": []byte("original-cert"),
			"tls.key": []byte("original-key"),
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Failed to create secret: %v", err)
	}

	successCount, err := UpdateServingCertificates(clientset, validCert, testKey)
	if err != nil {
		t.Fatalf("UpdateServingCertificates() error = %v", err)
	}

	// Should have updated at least one secret
	if successCount == 0 {
		t.Error("UpdateServingCertificates() updated 0 secrets")
	}

	// Verify secret was updated
	updatedSecret, err := clientset.CoreV1().Secrets("openshift-kube-apiserver").Get(nil, secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated secret: %v", err)
	}

	if string(updatedSecret.Data["tls.crt"]) != string(validCert) {
		t.Error("UpdateServingCertificates() did not update certificate")
	}

	if string(updatedSecret.Data["tls.key"]) != string(testKey) {
		t.Error("UpdateServingCertificates() did not update key")
	}
}

// Helper function to generate a test certificate
func generateTestCertificate(t *testing.T) []byte {
	t.Helper()
	certPEM, _, err := CreateExpiredCertificate()
	if err != nil {
		t.Fatalf("Failed to generate test certificate: %v", err)
	}
	return certPEM
}
