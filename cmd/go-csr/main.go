package main

import (
	"flag"
	"fmt"
	"log"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"go-csr/internal/certificate"
	"go-csr/internal/kubeclient"
	"go-csr/internal/recovery"
)

func main() {
	// Parse command line flags
	var kubeconfigPath string
	var showHelp bool
	var recoverFlag bool
	var clusterName string
	var baseDomain string
	var insecureSkipTLSVerify bool
	var forceExpire bool
	var approveCSRs bool
	var fullRecovery bool
	var expireTarget string

	flag.StringVar(&kubeconfigPath, "kubeconfig", "", "Path to kubeconfig file (default: $(pwd)/workdir/auth/kubeconfig or KUBECONFIG env var or ~/.kube/config)")
	flag.BoolVar(&showHelp, "help", false, "Show help information")
	flag.BoolVar(&showHelp, "h", false, "Show help information")
	flag.BoolVar(&recoverFlag, "recover", false, "Recover cluster by generating and applying new API server certificates")
	flag.StringVar(&clusterName, "cluster-name", "sno", "Cluster name for recovery (default: sno)")
	flag.StringVar(&baseDomain, "base-domain", "", "Base domain for recovery (e.g., frntdeu1.pop.starlinkisp.net)")
	flag.BoolVar(&insecureSkipTLSVerify, "insecure-skip-tls-verify", false, "Skip TLS certificate verification (useful when certificates are expired)")
	flag.BoolVar(&forceExpire, "force-expire", false, "Force certificate expiration without interactive prompt")
	flag.BoolVar(&approveCSRs, "approve-csrs", false, "Approve all pending Certificate Signing Requests")
	flag.BoolVar(&fullRecovery, "full-recovery", false, "Perform full cluster recovery (approve CSRs, regenerate certs, restart operators)")
	flag.StringVar(&expireTarget, "expire-target", "apiserver", "Target certificates to expire: apiserver, kubelet, all (default: apiserver)")
	flag.Parse()

	// Show help if requested
	if showHelp {
		certificate.ShowUsage()
		return
	}

	// Get kubeconfig path
	actualKubeconfigPath := kubeclient.GetKubeconfigPath(kubeconfigPath)
	fmt.Printf("Using KUBECONFIG: %s\n", actualKubeconfigPath)
	if insecureSkipTLSVerify {
		fmt.Println("⚠️  WARNING: TLS certificate verification is disabled!")
	}

	// Create Kubernetes client
	clientset, err := kubeclient.NewClientWithInsecure(actualKubeconfigPath, insecureSkipTLSVerify)
	if err != nil {
		log.Fatalf("Failed to create Kubernetes client: %v", err)
	}

	// Handle CSR approval mode
	if approveCSRs {
		fmt.Println("\n=== APPROVING PENDING CERTIFICATE SIGNING REQUESTS ===")
		count, err := recovery.ApproveAllPendingCSRs(clientset)
		if err != nil {
			log.Fatalf("Failed to approve CSRs: %v", err)
		}
		fmt.Printf("\n✅ Approved %d pending CSRs\n", count)
		return
	}

	// Handle full recovery mode
	if fullRecovery {
		if baseDomain == "" {
			log.Fatalf("Base domain is required for full recovery. Use -base-domain flag")
		}

		// Create dynamic client for API server patching
		dynamicClient, err := kubeclient.NewDynamicClientWithInsecure(actualKubeconfigPath, insecureSkipTLSVerify)
		if err != nil {
			log.Fatalf("Failed to create dynamic client: %v", err)
		}

		// Create recovery config
		recoveryConfig := recovery.DefaultRecoveryConfig(clusterName, baseDomain, actualKubeconfigPath)

		// Perform full recovery
		err = recovery.FullClusterRecovery(clientset, dynamicClient, recoveryConfig)
		if err != nil {
			log.Fatalf("Full recovery failed: %v", err)
		}

		fmt.Println("\n✅ Full cluster recovery completed successfully!")
		return
	}

	// Handle recovery mode
	if recoverFlag {
		if baseDomain == "" {
			log.Fatalf("Base domain is required for recovery. Use -base-domain flag")
		}

		// Create dynamic client for API server patching
		dynamicClient, err := kubeclient.NewDynamicClientWithInsecure(actualKubeconfigPath, insecureSkipTLSVerify)
		if err != nil {
			log.Fatalf("Failed to create dynamic client: %v", err)
		}

		// Create recovery config
		recoveryConfig := recovery.DefaultRecoveryConfig(clusterName, baseDomain, actualKubeconfigPath)

		// Perform recovery
		err = recovery.RecoverCluster(clientset, dynamicClient, recoveryConfig)
		if err != nil {
			log.Fatalf("Recovery failed: %v", err)
		}

		fmt.Println("\n✅ Recovery completed successfully!")
		return
	}

	// Check all certificates in the cluster
	fmt.Println("\n=== CLUSTER CERTIFICATE HEALTH CHECK ===")
	certStatus, err := certificate.CheckAllCertificates(clientset)
	if err != nil {
		log.Fatalf("Failed to check certificates: %v", err)
	}

	// Display certificate status
	certificate.DisplayCertificateStatus(certStatus)

	// Handle force expire or interactive mode
	if !forceExpire {
		// Ask user if they want to proceed with certificate expiration
		fmt.Printf("\nDo you want to proceed with setting %s certificate(s) to expired? (y/N): ", expireTarget)
		var response string
		fmt.Scanln(&response)

		if strings.ToLower(response) != "y" && strings.ToLower(response) != "yes" {
			fmt.Println("Operation cancelled by user.")
			return
		}
	} else {
		fmt.Printf("\n⚠️  Force expire mode enabled. Proceeding to expire %s certificates...\n", expireTarget)
	}

	// Handle different expire targets
	switch expireTarget {
	case "apiserver":
		expireAPIServerCertificates(clientset)
	case "kubelet":
		expireKubeletCertificates(clientset)
	case "all":
		expireAPIServerCertificates(clientset)
		expireKubeletCertificates(clientset)
	default:
		log.Fatalf("Unknown expire target: %s. Use 'apiserver', 'kubelet', or 'all'", expireTarget)
	}
}

// expireAPIServerCertificates expires the kube-apiserver serving certificates
func expireAPIServerCertificates(clientset kubernetes.Interface) {
	// Create expired certificate
	expiredCert, expiredKey, err := certificate.CreateExpiredCertificate()
	if err != nil {
		log.Fatalf("Failed to create expired certificate: %v", err)
	}

	fmt.Println("Created expired kube-apiserver certificate successfully")

	// Update serving certificates
	fmt.Println("Updating kube-apiserver serving certificates to expired date...")
	successCount, err := certificate.UpdateServingCertificates(clientset, expiredCert, expiredKey)
	if err != nil {
		log.Fatalf("Failed to update serving certificates: %v", err)
	}

	if successCount == 0 {
		log.Fatalf("Failed to update any serving certificates")
	}

	fmt.Printf("\n🎯 Successfully updated %d/4 kube-apiserver serving certificates to expired date\n", successCount)
	fmt.Println("Certificate expiration date:", time.Now().Add(-24*time.Hour).Format(time.RFC3339))
	fmt.Println("\n⚠️  WARNING: The cluster API should now be inaccessible due to expired certificates!")
	fmt.Println("   This will break kubectl/oc access to the cluster.")
	fmt.Println("   To restore access, use: go-csr -recover -base-domain <domain> -insecure-skip-tls-verify")
}

// expireKubeletCertificates expires kubelet client/server certificates
func expireKubeletCertificates(clientset kubernetes.Interface) {
	fmt.Println("\n=== EXPIRING KUBELET CERTIFICATES ===")

	expiredCert, expiredKey, err := certificate.CreateExpiredKubeletCertificate()
	if err != nil {
		log.Fatalf("Failed to create expired kubelet certificate: %v", err)
	}

	fmt.Println("Created expired kubelet certificate successfully")

	// Update kubelet certificates
	successCount, err := certificate.UpdateKubeletCertificates(clientset, expiredCert, expiredKey)
	if err != nil {
		log.Fatalf("Failed to update kubelet certificates: %v", err)
	}

	if successCount == 0 {
		fmt.Println("⚠️  No kubelet certificates were updated (this may be normal for some cluster configurations)")
		return
	}

	fmt.Printf("\n🎯 Successfully updated %d kubelet certificates to expired date\n", successCount)
	fmt.Println("Certificate expiration date:", time.Now().Add(-24*time.Hour).Format(time.RFC3339))
	fmt.Println("\n⚠️  WARNING: Kubelet certificates are now expired!")
	fmt.Println("   Nodes may become NotReady and pods may fail to schedule.")
	fmt.Println("   To restore, use: go-csr -full-recovery -base-domain <domain> -insecure-skip-tls-verify")
}
