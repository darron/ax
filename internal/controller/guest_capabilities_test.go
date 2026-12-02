// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controller_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/google/ax/internal/controller"
	"github.com/google/ax/pkg/apis/v1alpha1"
)

const guestCapabilityImage = "us-docker.pkg.dev/example/agents/sandboxd@sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const trustedSDKLauncher = "exec /usr/local/bin/sandboxd --auth-token-sha256=\"$1\""

func trustedSDKLauncherSHA256() string {
	sum := sha256.Sum256([]byte(trustedSDKLauncher))
	return hex.EncodeToString(sum[:])
}

func trustedSDKCommands() []string {
	return []string{"/bin/sh", "-c", trustedSDKLauncher, "sbx-ax-sandboxd", strings.Repeat("b", 64)}
}

func TestParseGuestCapabilitiesPolicy(t *testing.T) {
	policy, err := controller.ParseGuestCapabilitiesPolicy("", "", "")
	if err != nil || policy.Image != "" || len(policy.Add) != 0 {
		t.Fatalf("empty policy = %+v, %v", policy, err)
	}
	for _, tc := range []struct {
		name, image, capabilities, launcher string
	}{
		{name: "missing launcher", image: guestCapabilityImage, capabilities: "CHOWN"},
		{name: "missing capabilities", image: guestCapabilityImage, launcher: trustedSDKLauncherSHA256()},
		{name: "missing image", capabilities: "CHOWN", launcher: trustedSDKLauncherSHA256()},
		{name: "unpinned image", image: "example/sandboxd:latest", capabilities: "CHOWN", launcher: trustedSDKLauncherSHA256()},
		{name: "invalid launcher", image: guestCapabilityImage, capabilities: "CHOWN", launcher: "not-a-sha256"},
		{name: "uppercase launcher", image: guestCapabilityImage, capabilities: "CHOWN", launcher: strings.Repeat("A", 64)},
		{name: "empty capability", image: guestCapabilityImage, capabilities: "CHOWN,,FOWNER", launcher: trustedSDKLauncherSHA256()},
		{name: "invalid capability", image: guestCapabilityImage, capabilities: "chown", launcher: trustedSDKLauncherSHA256()},
		{name: "all capabilities", image: guestCapabilityImage, capabilities: "ALL", launcher: trustedSDKLauncherSHA256()},
		{name: "kernel prefix", image: guestCapabilityImage, capabilities: "CAP_CHOWN", launcher: trustedSDKLauncherSHA256()},
		{name: "duplicate", image: guestCapabilityImage, capabilities: "CHOWN,CHOWN", launcher: trustedSDKLauncherSHA256()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := controller.ParseGuestCapabilitiesPolicy(tc.image, tc.capabilities, tc.launcher); err == nil {
				t.Fatal("incomplete or malformed policy accepted")
			}
		})
	}
	policy, err = controller.ParseGuestCapabilitiesPolicy(guestCapabilityImage, " FOWNER,CHOWN ", trustedSDKLauncherSHA256())
	if err != nil || strings.Join(policy.Add, ",") != "CHOWN,FOWNER" {
		t.Fatalf("valid policy = %+v, %v", policy, err)
	}
}

func TestGuestCapabilitiesRequireBothImageAndTrustedSDKCommand(t *testing.T) {
	policy, err := controller.ParseGuestCapabilitiesPolicy(guestCapabilityImage, "CHOWN,FOWNER", trustedSDKLauncherSHA256())
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.ForTask(guestCapabilityImage, &v1alpha1.TaskSpec{Commands: trustedSDKCommands()}); strings.Join(got, ",") != "CHOWN,FOWNER" {
		t.Fatalf("trusted SDK command denied: %v", got)
	}
	for _, tc := range []struct {
		name, image string
		commands    []string
	}{
		{name: "ordinary shared image", image: guestCapabilityImage},
		{name: "caller command", image: guestCapabilityImage, commands: []string{"/bin/sh", "-c", "id"}},
		{name: "image alias", image: strings.Replace(guestCapabilityImage, "sandboxd@", "sandboxd:alias@", 1), commands: trustedSDKCommands()},
		{name: "other image", image: strings.Replace(guestCapabilityImage, "/sandboxd@", "/other@", 1), commands: trustedSDKCommands()},
		{name: "extra argument", image: guestCapabilityImage, commands: append(trustedSDKCommands(), "caller-input")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := policy.ForTask(tc.image, &v1alpha1.TaskSpec{Commands: tc.commands}); len(got) != 0 {
				t.Fatalf("untrusted task received SDK capabilities: %v", got)
			}
		})
	}
	for i, replacement := range []string{"/bin/bash", "-lc", trustedSDKLauncher + "; id", "caller-argv0", "not-a-token-digest"} {
		commands := trustedSDKCommands()
		commands[i] = replacement
		if got := policy.ForTask(guestCapabilityImage, &v1alpha1.TaskSpec{Commands: commands}); len(got) != 0 {
			t.Fatalf("altered argv[%d] received SDK capabilities: %v", i, got)
		}
	}
}

func TestWorkspaceProfileNeverReceivesSDKCapabilities(t *testing.T) {
	_, _, template, err := controller.ResolveProfileTemplate("default", &v1alpha1.Profile{Image: guestCapabilityImage}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := template.GetContainers()[0].GetSecurityContext(); got != nil {
		t.Fatalf("image selection gave a generic/workspace profile SDK capabilities: %v", got)
	}
}

func TestSDKCapabilitiesRejectCallerEnvironmentAndWorkspace(t *testing.T) {
	policy, err := controller.ParseGuestCapabilitiesPolicy(guestCapabilityImage, "CHOWN,FOWNER", trustedSDKLauncherSHA256())
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"PATH", "LD_PRELOAD", "BASH_ENV", "AX_TASK_YAML", "AX_WORKSPACE_YAML", "SAFE_NAME"} {
		spec := &v1alpha1.TaskSpec{
			Commands: trustedSDKCommands(),
			Env:      []*v1alpha1.EnvVar{{Name: env, Value: "/workspace/caller"}},
		}
		if got := policy.ForTask(guestCapabilityImage, spec); len(got) != 0 {
			t.Fatalf("caller env %s received SDK capabilities: %v", env, got)
		}
	}
	spec := &v1alpha1.TaskSpec{Commands: trustedSDKCommands(), Workspace: &v1alpha1.WorkspaceRef{}}
	if got := policy.ForTask(guestCapabilityImage, spec); len(got) != 0 {
		t.Fatalf("workspace-bound task received SDK capabilities: %v", got)
	}
}
