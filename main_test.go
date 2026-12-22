package main

import (
	"flag"
	"os"
	"slices"
	"testing"
)

func TestMirrorConfiguration(t *testing.T) {
	tests := []struct {
		name      string
		setEnv    bool
		env       string
		args      []string
		want      []string
		wantHost  string
		wantRepo  string
		imageName string
	}{
		{
			name:      "default mirror when env unset",
			want:      []string{"hub.zstack.dpdns.org"},
			wantHost:  "hub.zstack.dpdns.org",
			wantRepo:  "ghcr.io/jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "empty env disables default mirror",
			setEnv:    true,
			env:       "",
			wantHost:  "ghcr.io",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "environment overrides default mirror",
			setEnv:    true,
			env:       "mirror.example.com",
			want:      []string{"mirror.example.com"},
			wantHost:  "mirror.example.com",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "explicit mirrors override default",
			args:      []string{"-m", "one.example.com,two.example.com"},
			want:      []string{"one.example.com", "two.example.com"},
			wantHost:  "one.example.com",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "flag overrides environment",
			setEnv:    true,
			env:       "env.example.com",
			args:      []string{"-m=cli.example.com"},
			want:      []string{"cli.example.com"},
			wantHost:  "cli.example.com",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "empty flag disables default and environment",
			setEnv:    true,
			env:       "env.example.com",
			args:      []string{"-m="},
			wantHost:  "ghcr.io",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "empty argument disables default and environment",
			setEnv:    true,
			env:       "env.example.com",
			args:      []string{"-m", ""},
			wantHost:  "ghcr.io",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "ignore blank flag entries",
			setEnv:    true,
			env:       "env.example.com",
			args:      []string{"-m", " , one.example.com, ,two.example.com, "},
			want:      []string{"one.example.com", "two.example.com"},
			wantHost:  "one.example.com",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "ignore blank environment entries",
			setEnv:    true,
			env:       " , one.example.com, , ",
			want:      []string{"one.example.com"},
			wantHost:  "one.example.com",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
		{
			name:      "blank list disables default and environment",
			setEnv:    true,
			env:       "env.example.com",
			args:      []string{"-m", " , "},
			wantHost:  "ghcr.io",
			wantRepo:  "jiayi-1994/ai-flowchart",
			imageName: "ghcr.io/jiayi-1994/ai-flowchart:sha-0520fbb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldEnv, hadEnv := os.LookupEnv("DOCKER_PULL_MIRRORS")
			t.Cleanup(func() {
				if hadEnv {
					os.Setenv("DOCKER_PULL_MIRRORS", oldEnv)
				} else {
					os.Unsetenv("DOCKER_PULL_MIRRORS")
				}
			})
			if tt.setEnv {
				os.Setenv("DOCKER_PULL_MIRRORS", tt.env)
			} else {
				os.Unsetenv("DOCKER_PULL_MIRRORS")
			}

			oldArgs, oldFlags := os.Args, flag.CommandLine
			t.Cleanup(func() { os.Args, flag.CommandLine = oldArgs, oldFlags })
			os.Args = append([]string{"dip", "-i", tt.imageName}, tt.args...)
			flag.CommandLine = flag.NewFlagSet("dip", flag.ContinueOnError)
			config := parseFlags()
			if !slices.Equal(config.Mirrors, tt.want) {
				t.Fatalf("mirrors = %v, want %v", config.Mirrors, tt.want)
			}
			registry, repo, _ := parseImageName(config.Image, config.Registry)
			config.Registry = registry
			config.Mirrors = mirrorsForRegistry(registry, config.Mirrors, true)
			var attempted []string
			var attemptedRepo string
			_, err := tryRegistries(config, func(host string) (any, error) {
				attempted = append(attempted, host)
				attemptedRepo = repositoryForHost(host, registry, repo)
				return "ok", nil
			})
			if err != nil || !slices.Equal(attempted, []string{tt.wantHost}) {
				t.Fatalf("attempted = %v, err = %v, want only %s", attempted, err, tt.wantHost)
			}
			if attemptedRepo != tt.wantRepo {
				t.Fatalf("repo = %q, want %q", attemptedRepo, tt.wantRepo)
			}
		})
	}
}

func TestRegistryMirrorSelectionAndPath(t *testing.T) {
	defaultMirror := []string{"hub.zstack.dpdns.org"}
	customMirror := []string{"mirror.example.com"}

	tests := []struct {
		name         string
		registry     string
		repo         string
		mirrors      []string
		manifest     bool
		wantMirrors  []string
		wantProxyRep string
	}{
		{
			name:         "docker hub manifest uses default mirror unprefixed",
			registry:     "registry-1.docker.io",
			repo:         "library/alpine",
			mirrors:      defaultMirror,
			manifest:     true,
			wantMirrors:  defaultMirror,
			wantProxyRep: "library/alpine",
		},
		{
			name:         "docker hub blob uses default mirror unprefixed",
			registry:     "docker.io",
			repo:         "library/nginx",
			mirrors:      defaultMirror,
			manifest:     false,
			wantMirrors:  defaultMirror,
			wantProxyRep: "library/nginx",
		},
		{
			name:         "ghcr manifest uses default mirror prefixed",
			registry:     "ghcr.io",
			repo:         "jiayi-1994/ai-flowchart",
			mirrors:      defaultMirror,
			manifest:     true,
			wantMirrors:  defaultMirror,
			wantProxyRep: "ghcr.io/jiayi-1994/ai-flowchart",
		},
		{
			name:         "ghcr blob uses default mirror prefixed",
			registry:     "ghcr.io",
			repo:         "jiayi-1994/ai-flowchart",
			mirrors:      defaultMirror,
			manifest:     false,
			wantMirrors:  defaultMirror,
			wantProxyRep: "ghcr.io/jiayi-1994/ai-flowchart",
		},
		{
			name:         "k8s registry uses default mirror prefixed",
			registry:     "registry.k8s.io",
			repo:         "pause",
			mirrors:      defaultMirror,
			manifest:     false,
			wantMirrors:  defaultMirror,
			wantProxyRep: "registry.k8s.io/pause",
		},
		{
			name:         "quay registry uses default mirror prefixed",
			registry:     "quay.io",
			repo:         "prometheus/busybox",
			mirrors:      defaultMirror,
			manifest:     false,
			wantMirrors:  defaultMirror,
			wantProxyRep: "quay.io/prometheus/busybox",
		},
		{
			name:         "private registry bypasses default mirror",
			registry:     "172.27.208.223:10043",
			repo:         "xjy/worktest/busybox",
			mirrors:      defaultMirror,
			manifest:     true,
			wantMirrors:  nil,
			wantProxyRep: "172.27.208.223:10043/xjy/worktest/busybox",
		},
		{
			name:         "custom mirror keeps legacy ghcr manifest unprefixed",
			registry:     "ghcr.io",
			repo:         "jiayi-1994/ai-flowchart",
			mirrors:      customMirror,
			manifest:     true,
			wantMirrors:  customMirror,
			wantProxyRep: "jiayi-1994/ai-flowchart",
		},
		{
			name:         "custom mirror keeps legacy ghcr blob direct",
			registry:     "ghcr.io",
			repo:         "jiayi-1994/ai-flowchart",
			mirrors:      customMirror,
			manifest:     false,
			wantMirrors:  nil,
			wantProxyRep: "jiayi-1994/ai-flowchart",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotMirrors := mirrorsForRegistry(tt.registry, tt.mirrors, tt.manifest)
			if !slices.Equal(gotMirrors, tt.wantMirrors) {
				t.Fatalf("mirrorsForRegistry = %v, want %v", gotMirrors, tt.wantMirrors)
			}
			gotRepo := repositoryForHost(tt.mirrors[0], tt.registry, tt.repo)
			if gotRepo != tt.wantProxyRep {
				t.Fatalf("repositoryForHost(%s) = %q, want %q", tt.mirrors[0], gotRepo, tt.wantProxyRep)
			}
			if fallbackRepo := repositoryForHost(tt.registry, tt.registry, tt.repo); fallbackRepo != tt.repo {
				t.Fatalf("fallback repositoryForHost = %q, want %q", fallbackRepo, tt.repo)
			}
		})
	}
}
