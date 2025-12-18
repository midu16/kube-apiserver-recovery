package types

import "time"

// CertificateInfo holds information about a certificate
type CertificateInfo struct {
	Namespace    string
	Name         string
	Type         string
	Subject      string
	Issuer       string
	NotBefore    time.Time
	NotAfter     time.Time
	IsExpired    bool
	DaysUntilExp int
	Age          int
}

// CertificateStatus represents the overall status of certificates
type CertificateStatus struct {
	TotalCertificates        int
	ExpiredCertificates      int
	ExpiringSoonCertificates int
	ValidCertificates        int
	Certificates             []CertificateInfo
}


