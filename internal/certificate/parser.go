package certificate

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	v1 "k8s.io/api/core/v1"

	"go-csr/pkg/types"
)

// ParseCertificatesFromSecret extracts all certificate information from a Kubernetes secret
// Handles certificate chains (multiple certificates in one PEM file)
func ParseCertificatesFromSecret(secret *v1.Secret) []types.CertificateInfo {
	var certInfos []types.CertificateInfo

	// Look for certificate data in common fields
	var certData []byte
	if data, ok := secret.Data["tls.crt"]; ok {
		certData = data
	} else if data, ok := secret.Data["cert"]; ok {
		certData = data
	} else if data, ok := secret.Data["certificate"]; ok {
		certData = data
	} else if data, ok := secret.Data["ca.crt"]; ok {
		certData = data
	} else if data, ok := secret.Data["ca-cert.pem"]; ok {
		certData = data
	} else if data, ok := secret.Data["server.crt"]; ok {
		certData = data
	} else if data, ok := secret.Data["client.crt"]; ok {
		certData = data
	}

	if certData == nil {
		return certInfos
	}

	// Parse all certificates in the PEM data (handles certificate chains)
	var block *pem.Block
	rest := certData
	certIndex := 0

	for len(rest) > 0 {
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		// Only process certificate blocks
		if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}

		certInfo := types.CertificateInfo{
			Namespace: secret.Namespace,
			Name:      secret.Name,
			Type:      string(secret.Type),
			Subject:   cert.Subject.String(),
			Issuer:    cert.Issuer.String(),
			NotBefore: cert.NotBefore,
			NotAfter:  cert.NotAfter,
		}

		// If multiple certificates, append index to name
		if certIndex > 0 {
			certInfo.Name = fmt.Sprintf("%s[%d]", secret.Name, certIndex)
		}

		certInfos = append(certInfos, certInfo)
		certIndex++
	}

	return certInfos
}

// ParseCertificatesFromConfigMap extracts certificate information from ConfigMaps
func ParseCertificatesFromConfigMap(configMap *v1.ConfigMap) []types.CertificateInfo {
	var certInfos []types.CertificateInfo

	// Check all data fields for certificates
	for key, value := range configMap.Data {
		// Look for certificate-like keys
		if strings.Contains(strings.ToLower(key), "cert") ||
			strings.Contains(strings.ToLower(key), "ca") ||
			strings.Contains(strings.ToLower(key), "tls") {
			certData := []byte(value)

			// Parse all certificates in the PEM data
			var block *pem.Block
			rest := certData
			certIndex := 0

			for len(rest) > 0 {
				block, rest = pem.Decode(rest)
				if block == nil {
					break
				}

				if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
					continue
				}

				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					continue
				}

				certInfo := types.CertificateInfo{
					Namespace: configMap.Namespace,
					Name:      fmt.Sprintf("%s/%s", configMap.Name, key),
					Type:      "ConfigMap",
					Subject:   cert.Subject.String(),
					Issuer:    cert.Issuer.String(),
					NotBefore: cert.NotBefore,
					NotAfter:  cert.NotAfter,
				}

				// If multiple certificates, append index
				if certIndex > 0 {
					certInfo.Name = fmt.Sprintf("%s/%s[%d]", configMap.Name, key, certIndex)
				}

				certInfos = append(certInfos, certInfo)
				certIndex++
			}
		}
	}

	// Also check binary data fields
	for key, value := range configMap.BinaryData {
		if strings.Contains(strings.ToLower(key), "cert") ||
			strings.Contains(strings.ToLower(key), "ca") ||
			strings.Contains(strings.ToLower(key), "tls") {
			certData := value

			var block *pem.Block
			rest := certData
			certIndex := 0

			for len(rest) > 0 {
				block, rest = pem.Decode(rest)
				if block == nil {
					break
				}

				if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
					continue
				}

				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					continue
				}

				certInfo := types.CertificateInfo{
					Namespace: configMap.Namespace,
					Name:      fmt.Sprintf("%s/%s", configMap.Name, key),
					Type:      "ConfigMap",
					Subject:   cert.Subject.String(),
					Issuer:    cert.Issuer.String(),
					NotBefore: cert.NotBefore,
					NotAfter:  cert.NotAfter,
				}

				if certIndex > 0 {
					certInfo.Name = fmt.Sprintf("%s/%s[%d]", configMap.Name, key, certIndex)
				}

				certInfos = append(certInfos, certInfo)
				certIndex++
			}
		}
	}

	return certInfos
}


