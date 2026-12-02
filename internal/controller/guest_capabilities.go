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

package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/google/ax/pkg/apis/v1alpha1"
	"github.com/google/go-containerregistry/pkg/name"
)

var capabilityName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
var sha256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)

// GuestCapabilitiesPolicy adds capabilities only to the operator-pinned SDK
// launcher on one exact guest image. Image selection alone never grants them.
type GuestCapabilitiesPolicy struct {
	Image          string
	Add            []string
	LauncherSHA256 string
}

// ParseGuestCapabilitiesPolicy reads the operator-owned image, capabilities
// and trusted launcher digest. An incomplete policy fails closed at startup.
func ParseGuestCapabilitiesPolicy(image, capabilities, launcherSHA256 string) (GuestCapabilitiesPolicy, error) {
	image = strings.TrimSpace(image)
	capabilities = strings.TrimSpace(capabilities)
	launcherSHA256 = strings.TrimSpace(launcherSHA256)
	if image == "" && capabilities == "" && launcherSHA256 == "" {
		return GuestCapabilitiesPolicy{}, nil
	}
	if image == "" || capabilities == "" || launcherSHA256 == "" {
		return GuestCapabilitiesPolicy{}, fmt.Errorf("AX_GUEST_CAPABILITIES_IMAGE, AX_GUEST_CAPABILITIES and AX_GUEST_CAPABILITIES_LAUNCHER_SHA256 must all be set")
	}
	if _, err := name.NewDigest(image); err != nil {
		return GuestCapabilitiesPolicy{}, fmt.Errorf("AX_GUEST_CAPABILITIES_IMAGE must be pinned by digest: %w", err)
	}
	if !sha256Hex.MatchString(launcherSHA256) {
		return GuestCapabilitiesPolicy{}, fmt.Errorf("AX_GUEST_CAPABILITIES_LAUNCHER_SHA256 must be 64 lowercase hexadecimal characters")
	}

	parts := strings.Split(capabilities, ",")
	add := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		capability := strings.TrimSpace(part)
		if !capabilityName.MatchString(capability) || capability == "ALL" || strings.HasPrefix(capability, "CAP_") {
			return GuestCapabilitiesPolicy{}, fmt.Errorf("AX_GUEST_CAPABILITIES contains invalid capability %q", capability)
		}
		if _, ok := seen[capability]; ok {
			return GuestCapabilitiesPolicy{}, fmt.Errorf("AX_GUEST_CAPABILITIES repeats capability %q", capability)
		}
		seen[capability] = struct{}{}
		add = append(add, capability)
	}
	sort.Strings(add)
	return GuestCapabilitiesPolicy{Image: image, Add: add, LauncherSHA256: launcherSHA256}, nil
}

// ForTask requires both the exact image and the fixed SDK argv contract. The
// only varying argument is the per-task token digest; no caller command or
// additional argument can receive the SDK capability set. Caller environment
// and workspace bindings are also excluded. Workspace profiles
// have no such launch command and never use this policy.
func (p GuestCapabilitiesPolicy) ForTask(image string, spec *v1alpha1.TaskSpec) []string {
	// Task env can alter shell/loader behavior before the launcher drops UID;
	// workspace setup can execute arbitrary commands before the task command.
	if spec == nil || len(spec.GetEnv()) != 0 || spec.GetWorkspace() != nil {
		return nil
	}
	commands := spec.GetCommands()
	if p.Image == "" || p.Image != image || p.LauncherSHA256 == "" || len(commands) != 5 {
		return nil
	}
	if commands[0] != "/bin/sh" || commands[1] != "-c" || commands[3] != "sbx-ax-sandboxd" || !sha256Hex.MatchString(commands[4]) {
		return nil
	}
	sum := sha256.Sum256([]byte(commands[2]))
	if hex.EncodeToString(sum[:]) != p.LauncherSHA256 {
		return nil
	}
	return slices.Clone(p.Add)
}
