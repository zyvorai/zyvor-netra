// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package kube

import (
	"context"
	"encoding/json"
	"time"
)

const leasedDenyPath = "/apis/netra.zyvor.dev/v1alpha1/leaseddenies"

// LeasedDeny is the cluster-scoped netra.zyvor.dev/v1alpha1 resource.
type LeasedDeny struct {
	Metadata struct {
		Name              string     `json:"name"`
		UID               string     `json:"uid"`
		Generation        int64      `json:"generation"`
		CreationTimestamp time.Time  `json:"creationTimestamp"`
		DeletionTimestamp *time.Time `json:"deletionTimestamp,omitempty"`
	} `json:"metadata"`
	Spec   LeasedDenySpec   `json:"spec"`
	Status LeasedDenyStatus `json:"status"`
}

// LeasedDenySpec is what the author asks for. It is immutable.
type LeasedDenySpec struct {
	TTL              string           `json:"ttl"`
	Rules            []LeasedDenyRule `json:"rules"`
	ConfirmRisk      string           `json:"confirmRisk,omitempty"`
	BreakGlassReason string           `json:"breakGlassReason,omitempty"`
}

// LeasedDenyRule is one of cidr, ip or port (with protocol).
type LeasedDenyRule struct {
	CIDR      string `json:"cidr,omitempty"`
	IP        string `json:"ip,omitempty"`
	Port      int    `json:"port,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Direction string `json:"direction"`
}

// LeasedDenyStatus is written by the controller only.
type LeasedDenyStatus struct {
	ObservedGeneration int64       `json:"observedGeneration,omitempty"`
	Phase              string      `json:"phase,omitempty"`
	Mode               string      `json:"mode"`
	GrantedAt          *time.Time  `json:"grantedAt,omitempty"`
	ExpiresAt          *time.Time  `json:"expiresAt,omitempty"`
	ActiveRules        int         `json:"activeRules"`
	Conditions         []Condition `json:"conditions,omitempty"`
}

// Condition follows the metav1.Condition shape.
type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
	ObservedGeneration int64     `json:"observedGeneration,omitempty"`
}

// ListLeasedDenies returns every LeasedDeny. A failed page fails the whole
// list, so a caller never mistakes part of it for all of it.
func (c *Client) ListLeasedDenies(ctx context.Context) ([]LeasedDeny, error) {
	return listItems[LeasedDeny](ctx, c, leasedDenyPath)
}

// PatchLeasedDenyStatus writes the status subresource. The UID in the patch
// makes the API server refuse it if the object was deleted and re-created.
func (c *Client) PatchLeasedDenyStatus(ctx context.Context, name, uid string, st LeasedDenyStatus) error {
	body, err := json.Marshal(map[string]any{"metadata": map[string]string{"uid": uid}, "status": st})
	if err != nil {
		return err
	}
	return c.patch(ctx, leasedDenyPath+"/"+esc(name)+"/status", body, "application/merge-patch+json")
}
