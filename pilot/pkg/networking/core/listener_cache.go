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
	"encoding/binary"

	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"

	"istio.io/istio/pilot/pkg/features"
	"istio.io/istio/pilot/pkg/model"
	"istio.io/istio/pkg/config/gateway"
	"istio.io/istio/pkg/config/protocol"
	"istio.io/istio/pkg/util/hash"
)

// ListenerCache identifies a gateway listener before EnvoyFilter patches.
type ListenerCache struct {
	ListenerName string
	Scope        uint64
}

func (l *ListenerCache) Type() string {
	return model.LDSType
}

func (l *ListenerCache) Key() any {
	h := hash.New()
	h.Write(binary.LittleEndian.AppendUint64(nil, l.Scope))
	h.WriteString(l.ListenerName)
	return h.Sum64()
}

// XdsCacheImpl.Clear invalidates the entire LDS cache on non-route changes.
func (l *ListenerCache) DependentConfigs() []model.ConfigHash {
	return nil
}

func (l *ListenerCache) Cacheable() bool {
	return l.Scope != 0
}

// Decode a fresh copy because EnvoyFilter patches can mutate the listener.
func (l *ListenerCache) lookup(cache model.XdsCache) *listener.Listener {
	res := cache.Get(l)
	if res == nil || res.Resource == nil {
		return nil
	}
	out := &listener.Listener{}
	if err := res.Resource.UnmarshalTo(out); err != nil {
		return nil
	}
	return out
}

// TCP and passthrough filter chains embed VirtualService routes. Bypass the
// entire gateway if any such chain can contribute to a shared listener.
func (lb *ListenerBuilder) canCacheGatewayListeners() bool {
	if !features.EnableLDSCaching || !features.EnableXDSCaching || features.EnableUnsafeAssertions ||
		lb.node.ListenerCacheScope == 0 || lb.node.LastPushContext != lb.push || lb.node.LastPushTime.IsZero() {
		return false
	}
	for port, servers := range lb.node.MergedGateway.MergedServers {
		if protocol.Parse(port.Protocol).IsHTTP() {
			continue
		}
		for _, server := range servers.Servers {
			if !gateway.IsHTTPSServerWithTLSTermination(server) {
				return false
			}
		}
	}
	return true
}
