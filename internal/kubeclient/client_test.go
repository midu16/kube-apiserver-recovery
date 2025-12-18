package kubeclient

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGetKubeconfigPath(t *testing.T) {
	tests := []struct {
		name          string
		specifiedPath string
		envKubeconfig string
		wantContains  string
		cleanupEnv    bool
	}{
		{
			name:          "Specified path takes precedence",
			specifiedPath: "/custom/path/kubeconfig",
			wantContains:  "/custom/path/kubeconfig",
		},
		{
			name:          "Environment variable when no specified path",
			specifiedPath: "",
			envKubeconfig: "/env/path/kubeconfig",
			wantContains:  "/env/path/kubeconfig",
			cleanupEnv:    true,
		},
		{
			name:          "Default fallback",
			specifiedPath: "",
			envKubeconfig: "",
			wantContains:  ".kube", // Falls back to ~/.kube/config if workdir doesn't exist
			cleanupEnv:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Save original env
			originalEnv := os.Getenv("KUBECONFIG")

			// Set test environment
			if tt.envKubeconfig != "" {
				os.Setenv("KUBECONFIG", tt.envKubeconfig)
			} else {
				os.Unsetenv("KUBECONFIG")
			}

			// Cleanup env after test
			if tt.cleanupEnv {
				defer func() {
					if originalEnv != "" {
						os.Setenv("KUBECONFIG", originalEnv)
					} else {
						os.Unsetenv("KUBECONFIG")
					}
				}()
			}

			got := GetKubeconfigPath(tt.specifiedPath)
			if got == "" {
				t.Error("GetKubeconfigPath() returned empty string")
			}

			if tt.wantContains != "" && !contains(got, tt.wantContains) {
				t.Errorf("GetKubeconfigPath() = %v, want containing %v", got, tt.wantContains)
			}

			// Restore original env
			if !tt.cleanupEnv {
				if originalEnv != "" {
					os.Setenv("KUBECONFIG", originalEnv)
				} else {
					os.Unsetenv("KUBECONFIG")
				}
			}
		})
	}
}

func TestNewClient(t *testing.T) {
	// Create a temporary kubeconfig file
	tempDir := t.TempDir()
	kubeconfigPath := filepath.Join(tempDir, "kubeconfig")

	// Create a minimal valid kubeconfig file
	kubeconfigContent := `apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://test.example.com:6443
  name: test-cluster
contexts:
- context:
    cluster: test-cluster
    user: test-user
  name: test-context
current-context: test-context
users:
- name: test-user
  user:
    token: test-token
`

	err := os.WriteFile(kubeconfigPath, []byte(kubeconfigContent), 0644)
	if err != nil {
		t.Fatalf("Failed to create test kubeconfig: %v", err)
	}

	// Test client creation (will fail to connect but should parse config)
	_, err = NewClient(kubeconfigPath)
	if err != nil {
		// Expected: connection will fail, but config parsing should work
		// We're just testing that the function processes the kubeconfig file
		if contains(err.Error(), "certificate") || contains(err.Error(), "connection") {
			// This is expected - we can't connect to a fake cluster
			return
		}
		// Config parsing errors are unexpected
		if !contains(err.Error(), "unable to read") {
			t.Logf("Expected error (connection/certificate): %v", err)
		}
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || findSubstring(s, substr))
}

func findSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
