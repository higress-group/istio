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
	"crypto/sha256"
	"maps"
	"strings"

	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"

	"istio.io/istio/pilot/pkg/model"
	v3 "istio.io/istio/pilot/pkg/xds/v3"
	"istio.io/istio/pkg/config/constants"
)

type routeResourceDigests map[string][sha256.Size]byte

// Carry the comparison result across the send without updating the stream's
// baseline before the server has written the response.
type gatewayRouteDigestUpdate struct {
	previous, updated routeResourceDigests
	track             bool
}

// A rejected response cannot establish an acknowledged baseline for this type.
func (conn *Connection) invalidateGatewayRouteDigests(typeURL string) {
	delete(conn.deltaRouteDigests, typeURL)
}

// Unsubscribe can discard a route without a response. Forget its digest so it
// cannot stand in for a later subscription.
func (conn *Connection) forgetUnsubscribedGatewayRoutes(request *discovery.DeltaDiscoveryRequest) {
	digests := conn.deltaRouteDigests[request.TypeUrl]
	for _, name := range request.ResourceNamesUnsubscribe {
		delete(digests, name)
	}
}

// prepareGatewayRouteResponse filters the outgoing payload and returns the
// update to apply after a successful send. The full generator result has
// already been used to determine the watched names and removals.
func (conn *Connection) prepareGatewayRouteResponse(
	w *model.WatchedResource,
	req *model.PushRequest,
	resp *discovery.DeltaDiscoveryResponse,
) gatewayRouteDigestUpdate {
	typeURL := resp.TypeUrl
	if conn.proxy.Type != model.Router || (typeURL != v3.RouteType && (typeURL != v3.ScopedRouteType || !w.Wildcard)) {
		return gatewayRouteDigestUpdate{}
	}

	var previous, updated routeResourceDigests
	if w.NonceSent == w.NonceAcked {
		previous = conn.deltaRouteDigests[typeURL]
	}
	// A partial reply cannot reestablish an unconfirmed snapshot. The
	// initial reply is the exception, since this stream has no prior sends.
	if req.Delta.IsEmpty() || previous != nil || w.NonceSent == "" {
		var compareWith routeResourceDigests
		if req.Full && !req.Forced && req.Delta.IsEmpty() {
			compareWith = previous
		}
		resp.Resources, updated = changedGatewayRoutes(typeURL, resp.Resources, compareWith)
	}

	return gatewayRouteDigestUpdate{previous: previous, updated: updated, track: true}
}

// Keep unchanged resources from the acknowledged baseline and apply the
// additions and removals from a successful send.
func (conn *Connection) rememberGatewayRouteResponse(resp *discovery.DeltaDiscoveryResponse, update gatewayRouteDigestUpdate) {
	if !update.track {
		return
	}
	digests := update.previous
	if digests == nil {
		digests = update.updated
	} else {
		for _, name := range resp.RemovedResources {
			delete(digests, name)
		}
		maps.Copy(digests, update.updated)
	}
	if len(digests) == 0 {
		conn.invalidateGatewayRouteDigests(resp.TypeUrl)
		return
	}
	if conn.deltaRouteDigests == nil {
		conn.deltaRouteDigests = make(map[string]routeResourceDigests)
	}
	conn.deltaRouteDigests[resp.TypeUrl] = digests
}

// Compare the serialized payload of each scope or host RDS resource by name.
// Without an acknowledged baseline, keep the original response.
func changedGatewayRoutes(typeURL string, resources model.Resources, previous routeResourceDigests) (model.Resources, routeResourceDigests) {
	var changed model.Resources
	var digests routeResourceDigests
	for _, resource := range resources {
		if resource.Resource != nil && (typeURL == v3.ScopedRouteType || strings.HasPrefix(resource.Name, constants.HigressHostRDSNamePrefix)) {
			digest := sha256.Sum256(resource.Resource.Value)
			if old, ok := previous[resource.Name]; ok && old == digest {
				continue
			}
			if digests == nil {
				digests = make(routeResourceDigests)
			}
			digests[resource.Name] = digest
		}
		if previous != nil {
			changed = append(changed, resource)
		}
	}
	if previous == nil {
		return resources, digests
	}
	return changed, digests
}
