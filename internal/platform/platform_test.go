// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright © MANDEM

package platform

import (
	"strings"
	"testing"

	"github.com/ceffio-suite/ceffio/internal/charts"
)

// TestLesNamespacesAdoptesSontDeclaresParLeChart: adopterNamespaces ne doit
// nommer que des namespaces que le chart déclare, et ne doit pas oublier les
// deux qu'une installation peut avoir créés hors Helm : ceffio-vault (release
// OpenBao) et ceffio-website (module website installé avant 0.12.0). Oublier
// le second a arrêté la mise à niveau 0.12.0 sur « Namespace ceffio-website
// ... cannot be imported into the current release ».
func TestLesNamespacesAdoptesSontDeclaresParLeChart(t *testing.T) {
	b, err := charts.FS.ReadFile("ceffio/values.yaml")
	if err != nil {
		t.Fatalf("values.yaml unreadable: %v", err)
	}
	declares := map[string]bool{}
	for _, ligne := range strings.Split(string(b), "\n") {
		l := strings.TrimSpace(ligne)
		if strings.HasPrefix(l, "#") || !strings.HasSuffix(l, ": {}") {
			continue
		}
		nom := strings.TrimSuffix(l, ": {}")
		if nom != "" && !strings.ContainsAny(nom, " \t") {
			declares["ceffio-"+nom] = true
		}
	}
	for _, ns := range namespacesAAdopter {
		if !declares[ns] {
			t.Errorf("adopterNamespaces cite %q, que le chart ne déclare pas", ns)
		}
	}
	for _, attendu := range []string{"ceffio-vault", "ceffio-website"} {
		trouve := false
		for _, ns := range namespacesAAdopter {
			if ns == attendu {
				trouve = true
				break
			}
		}
		if !trouve {
			t.Errorf("adopterNamespaces a oublié %q : helm upgrade refuse un namespace "+
				"existant sans métadonnées de release", attendu)
		}
	}
}
