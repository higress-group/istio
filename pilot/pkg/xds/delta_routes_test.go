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

package xds

import (
	"testing"

	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	status "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	"istio.io/istio/pilot/pkg/model"
	v3 "istio.io/istio/pilot/pkg/xds/v3"
	"istio.io/istio/pkg/config/constants"
	"istio.io/istio/pkg/test/util/assert"
)

// Keep generation deterministic so the test isolates what the server actually sends.
type deltaRouteTestGenerator struct {
	resources model.Resources
}

func (g *deltaRouteTestGenerator) Generate(_ *model.Proxy, w *model.WatchedResource, _ *model.PushRequest) (model.Resources, model.XdsLogDetails, error) {
	if w.TypeUrl == v3.ScopedRouteType {
		return g.resources, model.DefaultXdsLogDetails, nil
	}
	var res model.Resources
	for _, r := range g.resources {
		if w.ResourceNames.Contains(r.Name) {
			res = append(res, r)
		}
	}
	return res, model.DefaultXdsLogDetails, nil
}

// Record the response at the transport boundary while exercising the real request and push paths.
type deltaRouteTestStream struct {
	DeltaDiscoveryStream
	responses []*discovery.DeltaDiscoveryResponse
}

func (s *deltaRouteTestStream) Send(resp *discovery.DeltaDiscoveryResponse) error {
	s.responses = append(s.responses, resp)
	return nil
}

func TestDeltaGatewayRoutes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		typeURL string
		prefix  string
	}{
		{name: "scopes", typeURL: v3.ScopedRouteType},
		{name: "routes", typeURL: v3.RouteType, prefix: constants.HigressHostRDSNamePrefix},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, c, d := tc.prefix+"a", tc.prefix+"b", tc.prefix+"c", tc.prefix+"d"
			resource := func(name, body string) *discovery.Resource {
				return &discovery.Resource{Name: name, Resource: &anypb.Any{TypeUrl: tc.typeURL, Value: []byte(body)}}
			}
			originalA, originalB, originalC := resource(a, "original"), resource(b, "removed"), resource(c, "unchanged")
			generator := &deltaRouteTestGenerator{resources: model.Resources{originalA, originalB, originalC}}
			server := &DiscoveryServer{Generators: map[string]model.XdsResourceGenerator{tc.typeURL: generator}}
			connect := func() (*Connection, *deltaRouteTestStream) {
				stream := &deltaRouteTestStream{}
				conn := newDeltaConnection("", stream)
				conn.proxy = &model.Proxy{
					Type: model.Router, Metadata: &model.NodeMetadata{}, LastPushContext: &model.PushContext{},
					WatchedResources: map[string]*model.WatchedResource{},
				}
				return conn, stream
			}
			conn, stream := connect()
			request := func(req *discovery.DeltaDiscoveryRequest) {
				t.Helper()
				req.TypeUrl = tc.typeURL
				assert.NoError(t, server.processDeltaRequest(req, conn))
			}
			push := func() {
				t.Helper()
				assert.NoError(t, server.pushDeltaXds(conn, conn.proxy.GetWatchedResource(tc.typeURL),
					&model.PushRequest{Full: true, Push: conn.proxy.LastPushContext}))
			}
			response := func(wantNames, wantRemoved []string) *discovery.DeltaDiscoveryResponse {
				t.Helper()
				assert.Equal(t, len(stream.responses), 1)
				got := stream.responses[0]
				stream.responses = nil
				names := make([]string, 0, len(got.Resources))
				for _, r := range got.Resources {
					names = append(names, r.Name)
				}
				assert.Equal(t, names, wantNames)
				assert.Equal(t, got.RemovedResources, wantRemoved)
				return got
			}
			ack := func(resp *discovery.DeltaDiscoveryResponse) {
				t.Helper()
				request(&discovery.DeltaDiscoveryRequest{ResponseNonce: resp.Nonce})
			}

			var subscriptions []string
			if tc.typeURL == v3.RouteType {
				subscriptions = []string{a, b, c}
			}
			request(&discovery.DeltaDiscoveryRequest{ResourceNamesSubscribe: subscriptions})
			ack(response([]string{a, b, c}, nil))

			// A changed, B was deleted, and C should stay in Envoy without a resend.
			generator.resources = model.Resources{resource(a, "modified"), originalC}
			push()
			changed := response([]string{a}, []string{b})
			assert.Equal(t, string(changed.Resources[0].Resource.Value), "modified")
			ack(changed)
			if tc.typeURL == v3.RouteType {
				request(&discovery.DeltaDiscoveryRequest{ResourceNamesUnsubscribe: []string{b}})
			}
			push()
			assert.Equal(t, len(stream.responses), 0)

			// A new scope is pushed. Envoy asks for the corresponding named RDS resource.
			generator.resources = append(generator.resources, resource(d, "new"))
			if tc.typeURL == v3.ScopedRouteType {
				push()
			} else {
				request(&discovery.DeltaDiscoveryRequest{ResourceNamesSubscribe: []string{d}})
			}
			response([]string{d}, nil)

			// Without an ACK for D, the next complete push must not assume it arrived.
			push()
			ack(response([]string{a, c, d}, nil))
			if tc.typeURL == v3.RouteType {
				// A fresh request needs the same resource even if this stream sent it before.
				request(&discovery.DeltaDiscoveryRequest{ResourceNamesUnsubscribe: []string{d}})
				assert.Equal(t, len(stream.responses), 0)
				request(&discovery.DeltaDiscoveryRequest{ResourceNamesSubscribe: []string{d}})
				ack(response([]string{d}, nil))
			}
			push()
			assert.Equal(t, len(stream.responses), 0)

			// Removing D alone must still send a deletion, despite filtering all payloads.
			generator.resources = generator.resources[:2]
			push()
			ack(response([]string{}, []string{d}))
			if tc.typeURL == v3.RouteType {
				request(&discovery.DeltaDiscoveryRequest{ResourceNamesUnsubscribe: []string{d}})
			}

			// A NACK must invalidate the comparison baseline; the next push resends the current snapshot.
			generator.resources = model.Resources{resource(a, "modified again"), originalC}
			push()
			pending := response([]string{a}, nil)
			request(&discovery.DeltaDiscoveryRequest{ResponseNonce: pending.Nonce, ErrorDetail: &status.Status{Message: "rejected"}})
			push()
			ack(response([]string{a, c}, nil))
			push()
			assert.Equal(t, len(stream.responses), 0)

			// The old stream's ACKs cannot suppress a reconnect response.
			conn, stream = connect()
			request(&discovery.DeltaDiscoveryRequest{InitialResourceVersions: map[string]string{a: "old", c: "old"}})
			ack(response([]string{a, c}, nil))
			push()
			assert.Equal(t, len(stream.responses), 0)

			if tc.typeURL == v3.RouteType {
				// A regular listener-wide route keeps its existing send behavior.
				generator.resources = append(generator.resources, resource("http.80", "whole route table"))
				request(&discovery.DeltaDiscoveryRequest{ResourceNamesSubscribe: []string{"http.80"}})
				ack(response([]string{"http.80"}, nil))
				push()
				ack(response([]string{"http.80"}, nil))
			}
		})
	}
}
