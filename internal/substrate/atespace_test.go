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

package substrate

import (
	"context"
	"testing"

	ateapipb "go.ate.dev/substrate/api/ateapi/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type atespaceControl struct {
	ateapipb.ControlClient
	getErr    error
	createErr error
	gets      int
	creates   int
	t         *testing.T
}

func (m *atespaceControl) GetAtespace(_ context.Context, req *ateapipb.GetAtespaceRequest, _ ...grpc.CallOption) (*ateapipb.Atespace, error) {
	m.gets++
	if req.GetAtespace().GetName() != "team-space" {
		m.t.Fatalf("wrong lookup: %v", req)
	}
	if m.getErr != nil {
		return nil, m.getErr
	}
	return &ateapipb.Atespace{Metadata: &ateapipb.ResourceMetadata{Name: "team-space"}}, nil
}

func (m *atespaceControl) CreateAtespace(_ context.Context, req *ateapipb.CreateAtespaceRequest, _ ...grpc.CallOption) (*ateapipb.Atespace, error) {
	m.creates++
	if req.GetAtespace().GetMetadata().GetName() != "team-space" {
		m.t.Fatalf("wrong creation: %v", req)
	}
	return nil, m.createErr
}

func TestEnsureAtespaceUsesExistingBeforeCreate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		getErr    error
		createErr error
		creates   int
		wantCode  codes.Code
	}{
		{name: "existing editor needs no global create", createErr: status.Error(codes.PermissionDenied, "global create denied")},
		{name: "absent is created", getErr: status.Error(codes.NotFound, "absent"), creates: 1},
		{name: "concurrent creation is accepted", getErr: status.Error(codes.NotFound, "absent"), createErr: status.Error(codes.AlreadyExists, "created concurrently"), creates: 1},
		{name: "lookup denial is preserved", getErr: status.Error(codes.PermissionDenied, "read denied"), wantCode: codes.PermissionDenied},
		{name: "create denial is preserved", getErr: status.Error(codes.NotFound, "absent"), createErr: status.Error(codes.PermissionDenied, "global create denied"), creates: 1, wantCode: codes.PermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := &atespaceControl{t: t, getErr: tc.getErr, createErr: tc.createErr}
			c := &Client{control: control}
			err := c.EnsureAtespace(context.Background(), "team-space")
			if status.Code(err) != tc.wantCode || control.gets != 1 || control.creates != tc.creates {
				t.Fatalf("err=%v gets=%d creates=%d", err, control.gets, control.creates)
			}
		})
	}
}
