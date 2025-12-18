package certificate

import (
	"testing"

	"go-csr/pkg/types"
)

func TestDisplayCertificateStatus(t *testing.T) {
	status := &types.CertificateStatus{
		TotalCertificates:        5,
		ExpiredCertificates:      1,
		ExpiringSoonCertificates: 2,
		ValidCertificates:        2,
		Certificates: []types.CertificateInfo{
			{
				Namespace:    "test-ns",
				Name:         "expired-cert",
				IsExpired:    true,
				DaysUntilExp: -5,
			},
			{
				Namespace:    "test-ns",
				Name:         "expiring-soon",
				IsExpired:    false,
				DaysUntilExp: 15,
			},
		},
	}

	// This test just verifies the function doesn't panic
	// Actual output testing would require capturing stdout
	DisplayCertificateStatus(status)
}

func TestShowUsage(t *testing.T) {
	// This test just verifies the function doesn't panic
	ShowUsage()
}


