package certificate

import (
	"fmt"
	"os"
	"sort"

	"go-csr/pkg/types"
)

// DisplayCertificateStatus shows a comprehensive report of certificate health
func DisplayCertificateStatus(status *types.CertificateStatus) {
	fmt.Printf("\n📊 CERTIFICATE HEALTH SUMMARY\n")
	fmt.Printf("═══════════════════════════════════════════════════════════════\n")
	fmt.Printf("Total Certificates:     %d\n", status.TotalCertificates)
	fmt.Printf("✅ Valid:              %d\n", status.ValidCertificates)
	fmt.Printf("⚠️  Expiring Soon (≤30d): %d\n", status.ExpiringSoonCertificates)
	fmt.Printf("❌ Expired:            %d\n", status.ExpiredCertificates)

	if status.ExpiredCertificates > 0 || status.ExpiringSoonCertificates > 0 {
		fmt.Printf("\n🚨 ATTENTION REQUIRED:\n")
		fmt.Printf("═══════════════════════════════════════════════════════════════\n")

		// Sort certificates by expiration date
		sort.Slice(status.Certificates, func(i, j int) bool {
			return status.Certificates[i].NotAfter.Before(status.Certificates[j].NotAfter)
		})

		for _, cert := range status.Certificates {
			if cert.IsExpired || cert.DaysUntilExp <= 30 {
				statusIcon := "❌"
				if !cert.IsExpired && cert.DaysUntilExp > 0 {
					statusIcon = "⚠️"
				}

				fmt.Printf("%s %s/%s\n", statusIcon, cert.Namespace, cert.Name)
				fmt.Printf("   Subject: %s\n", cert.Subject)
				fmt.Printf("   Issuer:  %s\n", cert.Issuer)
				fmt.Printf("   Expires: %s", cert.NotAfter.Format("2006-01-02 15:04:05 MST"))

				if cert.IsExpired {
					fmt.Printf(" (EXPIRED %d days ago)\n", -cert.DaysUntilExp)
				} else if cert.DaysUntilExp <= 30 {
					fmt.Printf(" (expires in %d days)\n", cert.DaysUntilExp)
				}
				fmt.Printf("   Age:     %d days\n\n", cert.Age)
			}
		}
	}

	fmt.Printf("\n📋 ALL CERTIFICATES:\n")
	fmt.Printf("═══════════════════════════════════════════════════════════════\n")
	fmt.Printf("%-20s %-30s %-15s %-20s\n", "NAMESPACE", "NAME", "STATUS", "EXPIRES")
	fmt.Printf("%-20s %-30s %-15s %-20s\n", "─────────", "────", "──────", "───────")

	for _, cert := range status.Certificates {
		status := "✅ Valid"
		if cert.IsExpired {
			status = "❌ Expired"
		} else if cert.DaysUntilExp <= 30 {
			status = fmt.Sprintf("⚠️ %dd", cert.DaysUntilExp)
		}

		expireStr := cert.NotAfter.Format("2006-01-02")
		certName := cert.Name
		if len(certName) > 30 {
			certName = certName[:27] + "..."
		}
		certNamespace := cert.Namespace
		if len(certNamespace) > 20 {
			certNamespace = certNamespace[:17] + "..."
		}

		fmt.Printf("%-20s %-30s %-15s %-20s\n", certNamespace, certName, status, expireStr)
	}
}

// ShowUsage displays help information
func ShowUsage() {
	fmt.Printf("Go CSR - OpenShift Certificate Management & Recovery Tool\n")
	fmt.Printf("═══════════════════════════════════════════════════════════\n\n")
	fmt.Printf("USAGE:\n")
	fmt.Printf("  %s [OPTIONS]\n\n", os.Args[0])

	fmt.Printf("CERTIFICATE CHECKING OPTIONS:\n")
	fmt.Printf("  -kubeconfig string\n")
	fmt.Printf("        Path to kubeconfig file (default: KUBECONFIG env, ./workdir/auth/kubeconfig, or ~/.kube/config)\n")
	fmt.Printf("  -insecure-skip-tls-verify\n")
	fmt.Printf("        Skip TLS certificate verification (required when certificates are expired)\n\n")

	fmt.Printf("CERTIFICATE EXPIRATION OPTIONS (Testing):\n")
	fmt.Printf("  -force-expire\n")
	fmt.Printf("        Force certificate expiration without interactive prompt\n")
	fmt.Printf("  -expire-target string\n")
	fmt.Printf("        Target certificates to expire: apiserver, kubelet, all (default: apiserver)\n\n")

	fmt.Printf("RECOVERY OPTIONS:\n")
	fmt.Printf("  -recover\n")
	fmt.Printf("        Recover cluster by generating and applying new API server certificates\n")
	fmt.Printf("  -full-recovery\n")
	fmt.Printf("        Perform comprehensive cluster recovery (CSRs, certs, operators)\n")
	fmt.Printf("  -approve-csrs\n")
	fmt.Printf("        Approve all pending Certificate Signing Requests\n")
	fmt.Printf("  -cluster-name string\n")
	fmt.Printf("        Cluster name for recovery (default: sno)\n")
	fmt.Printf("  -base-domain string\n")
	fmt.Printf("        Base domain for recovery (required for -recover/-full-recovery)\n\n")

	fmt.Printf("HELP:\n")
	fmt.Printf("  -help, -h\n")
	fmt.Printf("        Show this help information\n\n")

	fmt.Printf("═══════════════════════════════════════════════════════════\n")
	fmt.Printf("EXAMPLES:\n")
	fmt.Printf("═══════════════════════════════════════════════════════════\n\n")

	fmt.Printf("1. Check certificate health:\n")
	fmt.Printf("   %s -kubeconfig ./kubeconfig\n\n", os.Args[0])

	fmt.Printf("2. Force expire API server certificates (testing):\n")
	fmt.Printf("   %s -force-expire -expire-target apiserver\n\n", os.Args[0])

	fmt.Printf("3. Expire all certificates (API server + kubelet):\n")
	fmt.Printf("   %s -force-expire -expire-target all\n\n", os.Args[0])

	fmt.Printf("4. Basic recovery (API server certificates only):\n")
	fmt.Printf("   %s -recover -base-domain example.com -insecure-skip-tls-verify\n\n", os.Args[0])

	fmt.Printf("5. Full cluster recovery (recommended for production):\n")
	fmt.Printf("   %s -full-recovery -base-domain example.com -insecure-skip-tls-verify\n\n", os.Args[0])

	fmt.Printf("6. Approve pending CSRs (node bootstrap recovery):\n")
	fmt.Printf("   %s -approve-csrs -insecure-skip-tls-verify\n\n", os.Args[0])

	fmt.Printf("═══════════════════════════════════════════════════════════\n")
	fmt.Printf("RECOVERY MODES:\n")
	fmt.Printf("═══════════════════════════════════════════════════════════\n\n")

	fmt.Printf("-recover (Basic Recovery):\n")
	fmt.Printf("  1. Generate new TLS certificate signed by cluster CA\n")
	fmt.Printf("  2. Create Secret in openshift-config namespace\n")
	fmt.Printf("  3. Patch apiserver cluster configuration\n")
	fmt.Printf("  4. Wait for kube-apiserver pods to restart\n\n")

	fmt.Printf("-full-recovery (Comprehensive Recovery):\n")
	fmt.Printf("  Follows OpenShift 4.x recovery procedures:\n")
	fmt.Printf("  1. Approve all pending Certificate Signing Requests\n")
	fmt.Printf("  2. Force certificate rotation (delete/regenerate)\n")
	fmt.Printf("  3. Generate and apply new API server certificate\n")
	fmt.Printf("  4. Monitor for additional CSRs during recovery\n")
	fmt.Printf("  5. Wait for API server pods to stabilize\n")
	fmt.Printf("  6. Final CSR approval pass\n\n")

	fmt.Printf("  Reference: https://access.redhat.com/solutions/5018231\n\n")

	fmt.Printf("═══════════════════════════════════════════════════════════\n")
	fmt.Printf("FEATURES:\n")
	fmt.Printf("═══════════════════════════════════════════════════════════\n")
	fmt.Printf("  • Comprehensive certificate health scanning across all namespaces\n")
	fmt.Printf("  • Certificate chain parsing (multiple certs in one file)\n")
	fmt.Printf("  • Expired and expiring (≤30 days) certificate detection\n")
	fmt.Printf("  • Interactive and non-interactive certificate expiration\n")
	fmt.Printf("  • Target-specific expiration (apiserver, kubelet, all)\n")
	fmt.Printf("  • CSR approval automation for node bootstrap recovery\n")
	fmt.Printf("  • Certificate regeneration using cluster CA\n")
	fmt.Printf("  • OpenShift operator restart capability\n")
	fmt.Printf("  • Detailed progress reporting and diagnostics\n\n")

	fmt.Printf("═══════════════════════════════════════════════════════════\n")
	fmt.Printf("⚠️  WARNING:\n")
	fmt.Printf("═══════════════════════════════════════════════════════════\n")
	fmt.Printf("  Certificate expiration will make your cluster inaccessible!\n")
	fmt.Printf("  Only use in test/lab environments with proper backup.\n\n")
}
