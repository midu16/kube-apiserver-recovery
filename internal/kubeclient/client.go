package kubeclient

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// GetKubeconfigPath determines the kubeconfig path with fallback logic
func GetKubeconfigPath(specifiedPath string) string {
	if specifiedPath != "" {
		return specifiedPath
	}

	// Try environment variable
	if envKubeconfig := os.Getenv("KUBECONFIG"); envKubeconfig != "" {
		return envKubeconfig
	}

	// Default to workdir/auth/kubeconfig relative to current working directory
	cwd, err := os.Getwd()
	if err == nil {
		defaultPath := filepath.Join(cwd, "workdir", "auth", "kubeconfig")
		if _, err := os.Stat(defaultPath); err == nil {
			return defaultPath
		}
	}

	// Fall back to standard location
	homeDir, err := os.UserHomeDir()
	if err == nil {
		return filepath.Join(homeDir, ".kube", "config")
	}

	return ""
}

// NewClient creates a new Kubernetes client from kubeconfig path
func NewClient(kubeconfigPath string) (*kubernetes.Clientset, error) {
	return NewClientWithInsecure(kubeconfigPath, false)
}

// NewClientWithInsecure creates a new Kubernetes client from kubeconfig path with optional TLS skip
func NewClientWithInsecure(kubeconfigPath string, insecureSkipTLSVerify bool) (*kubernetes.Clientset, error) {
	// Set KUBECONFIG environment variable
	os.Setenv("KUBECONFIG", kubeconfigPath)

	// Load kubeconfig
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, err
	}

	// Skip TLS verification if requested
	if insecureSkipTLSVerify {
		config.TLSClientConfig.Insecure = true
		config.TLSClientConfig.CAData = nil
		config.TLSClientConfig.CAFile = ""
	}

	// Create Kubernetes client
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}

	return clientset, nil
}

// NewDynamicClient creates a new dynamic Kubernetes client from kubeconfig path
func NewDynamicClient(kubeconfigPath string) (dynamic.Interface, error) {
	return NewDynamicClientWithInsecure(kubeconfigPath, false)
}

// NewDynamicClientWithInsecure creates a new dynamic Kubernetes client from kubeconfig path with optional TLS skip
func NewDynamicClientWithInsecure(kubeconfigPath string, insecureSkipTLSVerify bool) (dynamic.Interface, error) {
	// Set KUBECONFIG environment variable
	os.Setenv("KUBECONFIG", kubeconfigPath)

	// Load kubeconfig
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, err
	}

	// Skip TLS verification if requested
	if insecureSkipTLSVerify {
		config.TLSClientConfig.Insecure = true
		config.TLSClientConfig.CAData = nil
		config.TLSClientConfig.CAFile = ""
	}

	// Create dynamic client
	dynamicClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, err
	}

	return dynamicClient, nil
}

// GetClusterCA retrieves the cluster CA certificate from kubeconfig
func GetClusterCA(kubeconfigPath string) (*x509.Certificate, error) {
	// Load kubeconfig
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load kubeconfig: %v", err)
	}

	// Get CA data
	var caData []byte
	if len(config.CAData) > 0 {
		caData = config.CAData
	} else if config.CAFile != "" {
		var err error
		caData, err = os.ReadFile(config.CAFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA file: %v", err)
		}
	} else {
		return nil, fmt.Errorf("no CA certificate found in kubeconfig")
	}

	// Parse CA certificate
	block, _ := pem.Decode(caData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode CA certificate PEM")
	}

	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CA certificate: %v", err)
	}

	return caCert, nil
}

// GetClusterCAPEM retrieves the cluster CA certificate as PEM bytes from kubeconfig
func GetClusterCAPEM(kubeconfigPath string) ([]byte, error) {
	// Load kubeconfig
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load kubeconfig: %v", err)
	}

	// Get CA data
	var caData []byte
	if len(config.CAData) > 0 {
		caData = config.CAData
	} else if config.CAFile != "" {
		var err error
		caData, err = os.ReadFile(config.CAFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA file: %v", err)
		}
	} else {
		return nil, fmt.Errorf("no CA certificate found in kubeconfig")
	}

	return caData, nil
}
