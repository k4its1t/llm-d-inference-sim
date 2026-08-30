/*
Copyright 2026 The llm-d-inference-sim Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package communication

import (
	"net"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/valyala/fasthttp"
)

func TestFormatRequestHeadersRedactsAuthorization(t *testing.T) {
	var headers fasthttp.RequestHeader
	headers.Set(fasthttp.HeaderAuthorization, "Bearer secret-admin-token")
	headers.Set("X-Test-Header", "visible-value")

	formatted := formatRequestHeaders(&headers)
	if strings.Contains(formatted, "secret-admin-token") {
		t.Fatal("formatted request headers exposed the authorization credential")
	}
	if !strings.Contains(formatted, "Authorization: [REDACTED]") {
		t.Fatalf("formatted request headers did not contain an authorization redaction: %q", formatted)
	}
	if !strings.Contains(formatted, "X-Test-Header: visible-value") {
		t.Fatalf("formatted request headers omitted a non-sensitive header: %q", formatted)
	}
}

func adminRequestContext(t *testing.T, remoteIP, authorization string) *fasthttp.RequestCtx {
	t.Helper()
	var request fasthttp.Request
	request.Header.SetMethod(fasthttp.MethodPost)
	request.SetRequestURI("/admin/config")
	if authorization != "" {
		request.Header.Set(fasthttp.HeaderAuthorization, authorization)
	}
	ctx := &fasthttp.RequestCtx{}
	ctx.Init(&request, &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: 12345}, nil)
	return ctx
}

func TestAdminOnlyAllowsLoopbackWithoutConfiguredToken(t *testing.T) {
	communication := &Communication{logger: logr.Discard()}
	called := false
	handler := communication.adminOnly(func(_ *fasthttp.RequestCtx) { called = true })

	ctx := adminRequestContext(t, "127.0.0.1", "")
	handler(ctx)

	if !called {
		t.Fatal("loopback request did not reach admin handler")
	}
}

func TestAdminOnlyRejectsRemoteRequestWithoutConfiguredToken(t *testing.T) {
	communication := &Communication{logger: logr.Discard()}
	called := false
	handler := communication.adminOnly(func(_ *fasthttp.RequestCtx) { called = true })

	ctx := adminRequestContext(t, "192.0.2.10", "")
	handler(ctx)

	if called {
		t.Fatal("remote request reached admin handler without credentials")
	}
	if ctx.Response.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("status = %d, want %d", ctx.Response.StatusCode(), fasthttp.StatusForbidden)
	}
}

func TestAdminOnlyRequiresConfiguredTokenForEveryPeer(t *testing.T) {
	communication := &Communication{logger: logr.Discard(), adminToken: "expected-token"}
	handler := communication.adminOnly(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusNoContent)
	})

	unauthorized := adminRequestContext(t, "127.0.0.1", "Bearer wrong-token")
	handler(unauthorized)
	if unauthorized.Response.StatusCode() != fasthttp.StatusUnauthorized {
		t.Fatalf("wrong-token status = %d, want %d", unauthorized.Response.StatusCode(), fasthttp.StatusUnauthorized)
	}

	authorized := adminRequestContext(t, "192.0.2.10", "Bearer expected-token")
	handler(authorized)
	if authorized.Response.StatusCode() != fasthttp.StatusNoContent {
		t.Fatalf("valid-token status = %d, want %d", authorized.Response.StatusCode(), fasthttp.StatusNoContent)
	}
}
