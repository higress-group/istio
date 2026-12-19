// Copyright Istio Authors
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

package core

import (
	"testing"
	"time"

	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"google.golang.org/protobuf/proto"

	extensions "istio.io/api/extensions/v1alpha1"
	networking "istio.io/api/networking/v1alpha3"
	"istio.io/istio/pilot/pkg/features"
	"istio.io/istio/pilot/pkg/model"
	"istio.io/istio/pkg/config"
	"istio.io/istio/pkg/config/schema/gvk"
	"istio.io/istio/pkg/config/schema/kind"
	"istio.io/istio/pkg/test"
	"istio.io/istio/pkg/util/sets"
)

func TestGatewayLDSCache(t *testing.T) {
	test.SetForTest(t, &features.EnableXDSCaching, true)
	test.SetForTest(t, &features.EnableLDSCaching, true)
	test.SetForTest(t, &features.EnableUnsafeAssertions, false)
	cache := model.NewXdsCache()
	proxy := newHostRDSTestProxy("gateway", "test")
	proxy.ListenerCacheScope = 1
	http := hostRDSGatewayAndVirtualService("a", "test", "a.example.com")
	https := hostRDSTLSGatewayAndVirtualService("b", "test", "b.example.com")
	both := append(http, https...)
	build := func(configs []config.Config, wantStats string) map[string]*listener.Listener {
		t.Helper()
		cg := NewConfigGenTest(t, TestOptions{Configs: configs})
		cg.ConfigGen = NewConfigGenerator(cache)
		p := cg.SetupProxy(proxy)
		listeners, logs := cg.ConfigGen.BuildListeners(p, &model.PushRequest{Push: cg.PushContext(), Start: time.Now()})
		if logs.AdditionalInfo != wantStats {
			t.Fatalf("got %q, want %q", logs.AdditionalInfo, wantStats)
		}
		out := map[string]*listener.Listener{}
		for _, l := range listeners {
			if out[l.Name] != nil {
				t.Fatalf("duplicate listener %s", l.Name)
			}
			out[l.Name] = l
		}
		return out
	}
	clearConfig := func(k kind.Kind, name string) {
		cache.Clear(sets.New(model.ConfigKey{Kind: k, Name: name, Namespace: "default"}))
	}

	first := build(both, "cached:0/2")
	if len(first) != 2 {
		t.Fatalf("want HTTP and HTTPS listeners, got %d", len(first))
	}
	clearConfig(kind.VirtualService, "a")
	second := build(both, "cached:2/2")
	for name, original := range first {
		if original != second[name] {
			t.Fatalf("listener %s was patched again on a full hit", name)
		}
	}
	// Even if every remaining listener hits, never resurrect a removed listener.
	clearConfig(kind.Gateway, "b")
	remaining := build(http, "cached:1/1")
	if len(remaining) != 1 || !proto.Equal(remaining["0.0.0.0_80"], first["0.0.0.0_80"]) {
		t.Fatal("expected only the original HTTP listener")
	}
	build(both, "cached:1/2")
	clearConfig(kind.Gateway, "a")
	build(both, "cached:1/2")
	for _, k := range []kind.Kind{kind.Gateway, kind.EnvoyFilter, kind.WasmPlugin} {
		clearConfig(k, "unrelated")
		build(both, "cached:2/2")
	}
	plugin := config.Config{
		Meta: config.Meta{Name: "auth", Namespace: "istio-system", GroupVersionKind: gvk.WasmPlugin},
		Spec: &extensions.WasmPlugin{Url: "file:///auth.wasm"},
	}
	withPlugin := append(both, plugin)
	build(withPlugin, "cached:0/2")
	build(withPlugin, "cached:2/2")
	cache.Clear(sets.New(model.ConfigKey{Kind: kind.WasmPlugin, Name: plugin.Name, Namespace: plugin.Namespace}))
	build(withPlugin, "cached:0/2")
	// Removing a plugin may hit older entries for all the same listener names.
	unpatched := build(both, "cached:2/2")
	for name, original := range first {
		if !proto.Equal(original, unpatched[name]) {
			t.Fatalf("listener %s retained a removed plugin", name)
		}
	}
	filter := config.Config{
		Meta: config.Meta{Name: "extra", Namespace: "istio-system", GroupVersionKind: gvk.EnvoyFilter},
		Spec: &networking.EnvoyFilter{ConfigPatches: []*networking.EnvoyFilter_EnvoyConfigObjectPatch{{
			ApplyTo: networking.EnvoyFilter_LISTENER,
			Match:   &networking.EnvoyFilter_EnvoyConfigObjectMatch{Context: networking.EnvoyFilter_GATEWAY},
			Patch: &networking.EnvoyFilter_Patch{
				Operation: networking.EnvoyFilter_Patch_ADD,
				Value:     buildPatchStruct(`{"name":"added-listener"}`),
			},
		}}},
	}
	withFilter := append(both, filter)
	build(withFilter, "cached:0/2")
	if build(withFilter, "cached:2/2")["added-listener"] == nil {
		t.Fatal("full cache hit lost the listener added by EnvoyFilter")
	}
	cache.Clear(sets.New(model.ConfigKey{Kind: kind.EnvoyFilter, Name: filter.Name, Namespace: filter.Namespace}))
	build(withFilter, "cached:0/2")
	if build(both, "cached:2/2")["added-listener"] != nil {
		t.Fatal("reused the patched result after removing EnvoyFilter")
	}
	clearConfig(kind.AuthorizationPolicy, "new")
	build(both, "cached:0/2")
	proxy = newHostRDSTestProxy("gateway", "test")
	proxy.ListenerCacheScope = 2
	build(both, "cached:0/2")
	test.SetForTest(t, &features.EnableLDSCaching, false)
	build(both, "")
}

func TestGatewayLDSCacheBypassesPassthrough(t *testing.T) {
	test.SetForTest(t, &features.EnableXDSCaching, true)
	test.SetForTest(t, &features.EnableLDSCaching, true)
	test.SetForTest(t, &features.EnableUnsafeAssertions, false)
	configs := hostRDSTLSGatewayAndVirtualService("b", "test", "b.example.com")
	configs[0].Spec.(*networking.Gateway).Servers[0].Tls.Mode = networking.ServerTLSSettings_PASSTHROUGH
	configs = append(configs, hostRDSGatewayAndVirtualService("a", "test", "a.example.com")...)
	cg := NewConfigGenTest(t, TestOptions{Configs: configs})
	p := cg.SetupProxy(newHostRDSTestProxy("gateway", "test"))
	p.ListenerCacheScope = 1
	p.LastPushContext = cg.PushContext()
	p.LastPushTime = time.Now()
	if NewListenerBuilder(p, p.LastPushContext).canCacheGatewayListeners() {
		t.Fatal("passthrough chains depend on VirtualService routes")
	}
}
