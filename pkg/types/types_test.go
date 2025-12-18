package types

import (
	"testing"
	"time"
)

func TestCertificateInfo(t *testing.T) {
	cert := CertificateInfo{
		Namespace:    "test-ns",
		Name:         "test-cert",
		Type:         "kubernetes.io/tls",
		Subject:      "CN=test",
		Issuer:       "CN=issuer",
		NotBefore:    time.Now().Add(-365 * 24 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		IsExpired:    false,
		DaysUntilExp: 365,
		Age:          365,
	}

	if cert.Namespace != "test-ns" {
		t.Errorf("CertificateInfo.Namespace = %v, want test-ns", cert.Namespace)
	}

	if cert.Name != "test-cert" {
		t.Errorf("CertificateInfo.Name = %v, want test-cert", cert.Name)
	}

	if cert.IsExpired {
		t.Error("CertificateInfo.IsExpired = true, want false")
	}

	if cert.DaysUntilExp != 365 {
		t.Errorf("CertificateInfo.DaysUntilExp = %v, want 365", cert.DaysUntilExp)
	}
}

func TestCertificateStatus(t *testing.T) {
	status := CertificateStatus{
		TotalCertificates:        10,
		ExpiredCertificates:      2,
		ExpiringSoonCertificates: 3,
		ValidCertificates:        5,
		Certificates: []CertificateInfo{
			{Name: "cert1", IsExpired: true},
			{Name: "cert2", IsExpired: false, DaysUntilExp: 15},
		},
	}

	if status.TotalCertificates != 10 {
		t.Errorf("CertificateStatus.TotalCertificates = %v, want 10", status.TotalCertificates)
	}

	if status.ExpiredCertificates != 2 {
		t.Errorf("CertificateStatus.ExpiredCertificates = %v, want 2", status.ExpiredCertificates)
	}

	if status.ExpiringSoonCertificates != 3 {
		t.Errorf("CertificateStatus.ExpiringSoonCertificates = %v, want 3", status.ExpiringSoonCertificates)
	}

	if status.ValidCertificates != 5 {
		t.Errorf("CertificateStatus.ValidCertificates = %v, want 5", status.ValidCertificates)
	}

	if len(status.Certificates) != 2 {
		t.Errorf("CertificateStatus.Certificates len = %v, want 2", len(status.Certificates))
	}
}

func TestCertificateInfoExpired(t *testing.T) {
	now := time.Now()

	cert := CertificateInfo{
		NotBefore:    now.Add(-365 * 24 * time.Hour),
		NotAfter:     now.Add(-1 * 24 * time.Hour), // Expired yesterday
		IsExpired:    true,
		DaysUntilExp: -1, // Set manually for test
	}

	if !cert.IsExpired {
		t.Error("CertificateInfo.IsExpired = false, want true for expired certificate")
	}

	if cert.DaysUntilExp >= 0 {
		t.Error("CertificateInfo.DaysUntilExp should be negative for expired certificate")
	}
}

func TestCertificateInfoExpiringSoon(t *testing.T) {
	now := time.Now()

	cert := CertificateInfo{
		NotBefore:    now.Add(-365 * 24 * time.Hour),
		NotAfter:     now.Add(15 * 24 * time.Hour), // Expires in 15 days
		IsExpired:    false,
		DaysUntilExp: 15,
	}

	if cert.IsExpired {
		t.Error("CertificateInfo.IsExpired = true, want false for non-expired certificate")
	}

	if cert.DaysUntilExp != 15 {
		t.Errorf("CertificateInfo.DaysUntilExp = %v, want 15", cert.DaysUntilExp)
	}

	if cert.DaysUntilExp > 30 {
		t.Error("CertificateInfo should be flagged as expiring soon if DaysUntilExp <= 30")
	}
}
