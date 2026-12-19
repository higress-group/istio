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
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/protobuf/proto"

	networking "istio.io/api/networking/v1alpha3"
	"istio.io/istio/pilot/pkg/features"
	"istio.io/istio/pilot/pkg/model"
	"istio.io/istio/pkg/config"
	"istio.io/istio/pkg/config/schema/kind"
	"istio.io/istio/pkg/test"
	"istio.io/istio/pkg/util/sets"
)

type listenerCacheRecorder struct {
	model.XdsCache
	hits int
}

func (c *listenerCacheRecorder) Get(key model.XdsCacheEntry) *discovery.Resource {
	r := c.XdsCache.Get(key)
	if r != nil && key.Type() == model.LDSType {
		c.hits++
	}
	return r
}

func TestGatewayLDSCache(t *testing.T) {
	test.SetForTest(t, &features.EnableXDSCaching, true)
	test.SetForTest(t, &features.EnableLDSCaching, true)
	test.SetForTest(t, &features.EnableUnsafeAssertions, false)
	cache := &listenerCacheRecorder{XdsCache: model.NewXdsCache()}

	http := hostRDSGatewayAndVirtualService("a", "test", "a.example.com")
	https := hostRDSTLSGatewayAndVirtualService("b", "test", "b.example.com")
	both := append(http, https...)
	build := func(configs []config.Config, scope uint64, wantHits int) map[string]*listener.Listener {
		t.Helper()
		cg := NewConfigGenTest(t, TestOptions{Configs: configs})
		cg.ConfigGen = NewConfigGenerator(cache)
		p := cg.SetupProxy(newHostRDSTestProxy("gateway", "test"))
		p.ListenerCacheScope = scope
		p.LastPushContext = cg.PushContext()
		p.LastPushTime = time.Now()
		cache.hits = 0
		out := map[string]*listener.Listener{}
		for _, l := range cg.Listeners(p) {
			if out[l.Name] != nil {
				t.Fatalf("duplicate listener %s", l.Name)
			}
			out[l.Name] = l
		}
		if cache.hits != wantHits {
			t.Fatalf("got %d cache hits, want %d", cache.hits, wantHits)
		}
		return out
	}

	first := build(both, 1, 0)
	if len(first) != 2 {
		t.Fatalf("want HTTP and HTTPS listeners, got %d", len(first))
	}
	cache.Clear(sets.New(model.ConfigKey{Kind: kind.VirtualService, Name: "a", Namespace: "default"}))
	second := build(both, 1, 2)
	for name, original := range first {
		if !proto.Equal(original, second[name]) {
			t.Fatalf("listener %s changed on cache hit", name)
		}
		second[name].FilterChains = nil
	}
	// Even if every remaining listener hits, never resurrect a removed listener.
	remaining := build(http, 1, 1)
	if len(remaining) != 1 || !proto.Equal(remaining["0.0.0.0_80"], first["0.0.0.0_80"]) {
		t.Fatal("expected only the original HTTP listener")
	}
	build(both, 2, 0) // same proxy ID on a new connection
	for _, k := range []kind.Kind{kind.Gateway, kind.EnvoyFilter, kind.WasmPlugin, kind.AuthorizationPolicy} {
		cache.Clear(sets.New(model.ConfigKey{Kind: k, Name: "new"}))
		build(both, 1, 0)
	}
	test.SetForTest(t, &features.EnableLDSCaching, false)
	build(both, 1, 0)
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
