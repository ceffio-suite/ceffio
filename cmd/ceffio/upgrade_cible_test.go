// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright © MANDEM

package main

import (
	"testing"

	versionreg "github.com/ceffio-suite/ceffio/internal/version"
)

// TestLaCibleUpgradeContientLeBinaire : `ceffio upgrade` itère le registre,
// et le binaire — console, relais et rapporteur d'IP — n'y est pas. C'est
// ComposantBinaire qui le nomme, et la cible qui l'ajoute. L'oublier, c'est
// répondre « aucune dérive » pendant que la console reste sur une ancienne
// release (#65).
func TestLaCibleUpgradeContientLeBinaire(t *testing.T) {
	ancien := versionreg.Binary
	defer func() { versionreg.Binary = ancien }()
	versionreg.Binary = "v0.12.3"

	cible := cibleUpgrade()
	var trouve bool
	for _, c := range cible {
		if c.Nom != "ceffio" {
			continue
		}
		trouve = true
		if c.Image != "ghcr.io/ceffio-suite/ceffio:0.12.3" || c.Version != "0.12.3" {
			t.Errorf("composant binaire = %+v, attendu l'image 0.12.3", c)
		}
	}
	if !trouve {
		t.Fatal("la cible d'upgrade a oublié le binaire : la console resterait sur l'ancienne version")
	}
	if len(cible) != len(versionreg.Registry)+1 {
		t.Errorf("cible = %d composants, attendu le registre (%d) plus le binaire",
			len(cible), len(versionreg.Registry))
	}
}

// TestLaCibleUpgradeIgnoreUnBinaireDeDeveloppement : un `dev-…` ne nomme
// aucune image publiable ; le composant binaire ne doit pas entrer dans la
// cible.
func TestLaCibleUpgradeIgnoreUnBinaireDeDeveloppement(t *testing.T) {
	ancien := versionreg.Binary
	defer func() { versionreg.Binary = ancien }()
	versionreg.Binary = "0.0.0-dev"

	cible := cibleUpgrade()
	for _, c := range cible {
		if c.Nom == "ceffio" {
			t.Fatalf("un binaire de développement ne doit pas proposer d'image : %+v", c)
		}
	}
	if len(cible) != len(versionreg.Registry) {
		t.Errorf("cible = %d composants, attendu le registre seul (%d)", len(cible), len(versionreg.Registry))
	}
}
