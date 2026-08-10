package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	apimachineryvalidation "k8s.io/apimachinery/pkg/util/validation"
)

// SizeProfileGVR is the GroupVersionResource for the VdiSizeProfile CRD
// (Story 7.4). Cluster-scoped, like VdiProfile.
var SizeProfileGVR = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdisizeprofiles",
}

// TierResources is the resolved CPU/RAM/GPU for a tier, ready to be written
// straight into VdiSession.spec.resources (and VdiBatchJob.spec.resources).
type TierResources struct {
	CPU string
	RAM string
	GPU string
}

// SizeProfileRow is the flat shape exposed by GET /api/v1/size-profiles (user
// portal) and the operator CRUD endpoints. Cost/CO2 are deliberately not
// included here for the user-facing read (AC4 / FR-20 gating).
type SizeProfileRow struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Description string `json:"description,omitempty"`
	CPU         string `json:"cpu"`
	RAM         string `json:"ram"`
	GPU         string `json:"gpu,omitempty"`
	Order       int    `json:"order,omitempty"`
}

// ErrUnknownTier is returned by ResolveTier when the requested tier does not
// resolve to any known VdiSizeProfile (in either live, mock, or fallback
// mode). Handlers translate it into a 400 INVALID_PARAMETERS listing the
// available tier names.
var ErrUnknownTier = errors.New("unknown resource tier")

// builtinSizeProfiles is the fallback/seed definition for the three T-shirt
// tiers, and the single source of truth for the values that used to be
// hard-coded in six places in the codebase (Story 7.4 Context). Order follows
// `order` in the seeded CRs (Light=1, Standard=2, GPU=3).
//
// The canonical tier name written to VdiSession.spec.resourceTier is always the
// CR name (lowercase), never the displayName, so ResolveTier can look it back
// up — see the 1st-pass review finding on re-resolvability.
var builtinSizeProfiles = []SizeProfileRow{
	{
		Name: "light", DisplayName: "Light", Description: "1 CPU, 2 Go de RAM",
		CPU: "1", RAM: "2Gi", Order: 1,
	},
	{
		Name: "standard", DisplayName: "Standard", Description: "2 CPU, 4 Go de RAM",
		CPU: "2", RAM: "4Gi", Order: 2,
	},
	{
		Name: "gpu", DisplayName: "GPU", Description: "4 CPU, 8 Go de RAM, 1 GPU",
		CPU: "4", RAM: "8Gi", GPU: "1", Order: 3,
	},
}

// builtinSizeProfileRowsFromStruct returns a sorted copy of the built-in tier
// table, safe for the caller to hand straight to a JSON response.
func builtinSizeProfileRowsFromStruct() []SizeProfileRow {
	rows := make([]SizeProfileRow, len(builtinSizeProfiles))
	copy(rows, builtinSizeProfiles)
	sortSizeProfileRows(rows)
	return rows
}

// builtinSizeProfileRows returns the seeded mock-store representation of the
// built-in tier table (used to initialise and to reseed mockStorage.sizeProfiles).
func builtinSizeProfileRows() map[string]map[string]interface{} {
	rows := make(map[string]map[string]interface{}, len(builtinSizeProfiles))
	for _, sp := range builtinSizeProfiles {
		row := map[string]interface{}{
			"displayName": sp.DisplayName,
			"description": sp.Description,
			"cpu":         sp.CPU,
			"ram":         sp.RAM,
		}
		if sp.GPU != "" {
			row["gpu"] = sp.GPU
		}
		if sp.Order != 0 {
			row["order"] = int64(sp.Order)
		}
		rows[sp.Name] = row
	}
	return rows
}

// builtinTierNames returns the built-in tier names in sorted order.
func builtinTierNames() []string {
	names := make([]string, 0, len(builtinSizeProfiles))
	for _, sp := range builtinSizeProfiles {
		names = append(names, sp.Name)
	}
	sort.Strings(names)
	return names
}

// availableTierNames returns the sorted list of resolvable tier names. In live
// mode it reads the cluster's VdiSizeProfiles; otherwise it reports the
// built-in table. Used to build the "available tier names" error message (AC5).
//
// A live List that succeeds with zero items falls back to the built-in names,
// mirroring ListSizeProfiles and ResolveTier: on a CRD-applied-but-unseeded
// cluster those are exactly the tiers that still resolve, so reporting an empty
// list would advertise no tiers while session creation keeps working.
func availableTierNames(ctx context.Context) []string {
	if DynamicClient != nil {
		list, err := DynamicClient.Resource(SizeProfileGVR).List(ctx, metav1.ListOptions{})
		if err == nil {
			if len(list.Items) == 0 {
				return builtinTierNames()
			}
			names := make([]string, 0, len(list.Items))
			for _, item := range list.Items {
				names = append(names, item.GetName())
			}
			sort.Strings(names)
			return names
		}
		// A failed List must not silently report the built-in names as if they
		// were the cluster's — log so the 400 message cannot mislead.
		slog.Warn("failed to list size profiles for available-tier message", "error", err)
	}
	return builtinTierNames()
}

// isResolvableTierName reports whether a tier name can be used as a Kubernetes
// object name for a cluster-scoped CR (DNS-1123 subdomain: lowercase
// alphanumerics, '-' and '.', max 253 chars). It is deliberately wider than
// isValidK8sName (a DNS-1123 *label*, which the operator CRUD enforces on
// creation) so a profile applied directly with kubectl — e.g. `gpu.large` — is
// still resolvable rather than being listed in the picker and then rejected.
func isResolvableTierName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	return len(apimachineryvalidation.IsDNS1123Subdomain(name)) == 0
}

// ResolveTier lowercases the requested tier and returns its CPU/RAM/GPU plus
// the canonical tier name — always the CR name, so the value written to
// VdiSession.spec.resourceTier can be looked back up by this same function.
//
// Lookup order (AC5):
//  1. live: Get the VdiSizeProfile CR by the lowercased name;
//  2. on not-found OR a nil DynamicClient: fall back to the built-in table
//     (which mockStorage is seeded with), so a fresh cluster or mock mode
//     still resolves the three canonical tiers;
//  3. unknown tier → ErrUnknownTier.
//
// There is deliberately no caching and no informer: AC2 requires an edit to
// take effect on the very next create, and a Get per session creation is
// negligible.
func ResolveTier(ctx context.Context, tier string) (TierResources, string, error) {
	key := strings.ToLower(strings.TrimSpace(tier))

	// Reject anything the API server could not name an object before spending a
	// Get on it: client-go rejects an empty or malformed name with a plain error
	// that is not IsNotFound, which would surface as a 500 instead of a 400.
	if !isResolvableTierName(key) {
		return TierResources{}, "", ErrUnknownTier
	}

	if DynamicClient != nil {
		obj, err := DynamicClient.Resource(SizeProfileGVR).Get(ctx, key, metav1.GetOptions{})
		if err == nil {
			cpu, _, _ := unstructured.NestedString(obj.Object, "spec", "cpu")
			ram, _, _ := unstructured.NestedString(obj.Object, "spec", "ram")
			gpu, _, _ := unstructured.NestedString(obj.Object, "spec", "gpu")
			return TierResources{CPU: cpu, RAM: ram, GPU: gpu}, key, nil
		}
		if !apierrors.IsNotFound(err) {
			// A real Kubernetes API error must propagate, not silently fall
			// back to the built-in table — masking a broken API connection
			// behind "wrong tier" would be a lie.
			return TierResources{}, "", fmt.Errorf("resolve tier %q: %w", tier, err)
		}
		// CRD absent or resource missing → fall through to the built-in table.
	}

	// Mock mode / fallback: read from the store, which is seeded with the
	// built-in table and mutated by the operator CRUD in mock mode.
	store.mu.RLock()
	row, ok := store.sizeProfiles[key]
	store.mu.RUnlock()
	if !ok {
		return TierResources{}, "", ErrUnknownTier
	}
	cpu, _ := row["cpu"].(string)
	ram, _ := row["ram"].(string)
	gpu, _ := row["gpu"].(string)
	return TierResources{CPU: cpu, RAM: ram, GPU: gpu}, key, nil
}

// ListSizeProfiles returns the resolvable size profiles sorted by order then
// name, as the user portal's GET /api/v1/size-profiles expects. In live mode
// it reads the cluster's CRs; in mock/fallback mode it serves the store
// (seeded with the built-in table). Cost/CO2 fields are never projected here.
// Falls back to the built-in table when the live List returns zero items,
// so the portal is never empty on a CRD-applied-but-unseeded cluster.
func ListSizeProfiles(ctx context.Context) ([]SizeProfileRow, error) {
	if DynamicClient != nil {
		list, err := DynamicClient.Resource(SizeProfileGVR).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		rows := make([]SizeProfileRow, 0, len(list.Items))
		for _, item := range list.Items {
			cpu, _, _ := unstructured.NestedString(item.Object, "spec", "cpu")
			ram, _, _ := unstructured.NestedString(item.Object, "spec", "ram")
			gpu, _, _ := unstructured.NestedString(item.Object, "spec", "gpu")
			displayName, _, _ := unstructured.NestedString(item.Object, "spec", "displayName")
			description, _, _ := unstructured.NestedString(item.Object, "spec", "description")
			order, _, _ := unstructured.NestedInt64(item.Object, "spec", "order")
			rows = append(rows, SizeProfileRow{
				Name:        item.GetName(),
				DisplayName: displayName,
				Description: description,
				CPU:         cpu,
				RAM:         ram,
				GPU:         gpu,
				Order:       int(order),
			})
		}
		// Fall back to built-in table when no profiles are found in cluster
		if len(rows) == 0 {
			rows = builtinSizeProfileRowsFromStruct()
		} else {
			sortSizeProfileRows(rows)
		}
		return rows, nil
	}

	store.mu.RLock()
	rows := make([]SizeProfileRow, 0, len(store.sizeProfiles))
	for name, m := range store.sizeProfiles {
		displayName, _ := m["displayName"].(string)
		description, _ := m["description"].(string)
		cpu, _ := m["cpu"].(string)
		ram, _ := m["ram"].(string)
		gpu, _ := m["gpu"].(string)
		var order int
		switch v := m["order"].(type) {
		case int64:
			order = int(v)
		case int:
			order = v
		case float64:
			order = int(v)
		}
		rows = append(rows, SizeProfileRow{
			Name:        name,
			DisplayName: displayName,
			Description: description,
			CPU:         cpu,
			RAM:         ram,
			GPU:         gpu,
			Order:       order,
		})
	}
	store.mu.RUnlock()
	sortSizeProfileRows(rows)
	return rows, nil
}

// sizeProfileLess is the single ordering rule for every size-profile listing:
// by `order` ascending, with unset (zero) orders last, then by name. Shared by
// sortSizeProfileRows and sortOperatorSizeProfileRows so the user portal and the
// operator console can never drift apart on display order.
func sizeProfileLess(orderI int, nameI string, orderJ int, nameJ string) bool {
	iZero := orderI == 0
	jZero := orderJ == 0

	if iZero != jZero {
		// An unset order always sorts after an explicit one.
		return jZero
	}
	if !iZero && orderI != orderJ {
		return orderI < orderJ
	}
	return nameI < nameJ
}

// sortSizeProfileRows orders rows by order (ascending, zeros last) then name.
func sortSizeProfileRows(rows []SizeProfileRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		return sizeProfileLess(rows[i].Order, rows[i].Name, rows[j].Order, rows[j].Name)
	})
}

// GetSizeProfiles handles GET /api/v1/size-profiles (AC4/AC6). Read-only, for
// the user portal; any authenticated user may call it. Cost/CO2 fields are
// deliberately not exposed here — they are operator-facing until FR-20.
func GetSizeProfiles(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	rows, err := ListSizeProfiles(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "KUBERNETES_API_ERROR",
				"message": "Impossible de lister les profils de taille.",
			},
		})
		return
	}
	if rows == nil {
		rows = []SizeProfileRow{}
	}
	c.JSON(http.StatusOK, gin.H{"data": rows})
}
