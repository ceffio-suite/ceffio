// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright © MANDEM

// Package version records the image and chart versions deployed by Ceffio.
// It is the single source of truth for:
//
//   - "what exactly is this installation running?" (status);
//   - "what would change if I upgraded?" (upgrade).
//
// Before this registry, each module carried its image constants in its own
// corner (files.nextcloudImage, identity.keycloakImage…). It was enough to
// deploy, but made any comparison impossible: an upgrade command has nothing
// to compare if it must read nine files.
//
// Rule: versions are PINNED and never `latest`. A component following
// `latest` cannot be upgraded reproducibly — we know neither what runs
// before, nor what will run after.
package version

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Binary, Commit and Date describe the binary itself. They are injected at
// compile time by the CI/release workflows via
// -ldflags "-X github.com/ceffio-suite/ceffio/internal/version.Binary=...".
//
// WHY HERE AND NOT IN package main: these values must be readable by the
// internal code (ImageTag, to build the image references), not only by cobra
// for `--version`. Keeping them in main made them invisible to the rest of the
// program and forced the ldflags to target a symbol nobody else could reach.
var (
	Binary = "0.0.0-dev"
	Commit = ""
	Date   = ""
)

// reRelease recognizes a release tag (`v0.6.0`, `v0.6.0-rc.1`): only a
// release version can serve as an image tag as-is, a development build must be
// identified by the content of the binary.
var reRelease = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

// cheminExecutable is a package variable rather than a direct call to
// os.Executable so that tests can replace it: without that, the development
// tag would depend on the real test binary currently running, hence on the
// machine launching `go test` — impossible to verify deterministically.
var cheminExecutable = os.Executable

// ImageTag returns the Docker image tag corresponding to the current binary.
//
// WHY THIS DOUBLE REGIME: a release binary carries a public version
// (v0.6.0 → tag 0.6.0). A development build has no reliable version — two
// developers can have the same "0.0.0-dev" with different code. We then
// identify the binary by the hash of its content: same binary, same tag;
// different binary, different tag.
//
// The returned value must NEVER be empty: it becomes a Docker image tag, and a
// `registry/image:` reference (empty tag) is invalid — the deployment would
// fail with a message that would not say where the problem comes from.
func ImageTag() string {
	if reRelease.MatchString(Binary) {
		return strings.TrimPrefix(Binary, "v")
	}

	chemin, err := cheminExecutable()
	if err != nil {
		// Cannot locate the binary: we return a fixed tag rather than an
		// empty string (see the function's comment).
		return "dev-inconnu"
	}

	f, err := os.Open(chemin)
	if err != nil {
		return "dev-inconnu"
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "dev-inconnu"
	}
	// 12 hexadecimal characters: long enough to avoid practical collisions,
	// short enough to stay readable in `kubectl get pods`.
	return "dev-" + hex.EncodeToString(h.Sum(nil))[:12]
}

// Composant describes a deployed element and its pinned version.
type Composant struct {
	Nom     string `json:"nom"`     // readable name (keycloak, nextcloud…)
	Image   string `json:"image"`   // full reference, tag included
	Module  string `json:"module"`  // Go package that deploys it
	Role    string `json:"role"`    // what it is for, in one line
	Version string `json:"version"` // extracted tag, for comparison
	// Licence is the SPDX identifier of the upstream project, VERIFIED AT ITS
	// SOURCE (repository licence file or GitHub's licence detection) — never
	// guessed. "NOASSERTION" when the source does not state one: the SBOM has
	// to say "I do not know", not pick the most likely answer.
	Licence string `json:"licence"`
	// Optionnel marks a component that is NOT deployed on every installation,
	// even when its module is: the DNS-01 solver only runs for the providers
	// cert-manager does not know. Its absence is the normal state, and the SBOM
	// must not report it as a missing piece.
	Optionnel bool `json:"optionnel,omitempty"`
}

// Registry is the default inventory, aligned with the deployment code.
// Any change of an image in a module MUST be reflected here: the
// VerifierCoherence() function checks it and the test verifies it.
var Registry = []Composant{
	{
		Nom: "keycloak", Image: "quay.io/keycloak/keycloak:26.8.3-0@sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222",
		Module: "internal/identity", Role: "identity, OIDC SSO", Licence: "Apache-2.0",
	},
	{
		Nom: "nextcloud", Image: "docker.io/library/nextcloud:35.0.4@sha256:5595ae2387a168ecb18f68deb26bd6d18da38e10da689a1b229cc74a231a40cc",
		Module: "internal/files", Role: "files and documents", Licence: "AGPL-3.0-or-later",
	},
	{
		Nom: "talk-signaling", Image: "docker.io/strukturag/nextcloud-spreed-signaling:2.2.1@sha256:af696b8f5b71d4f3e76f952cadd0484fafced9538938abd452d7903faa50a38a",
		Module: "internal/talk", Role: "Talk: session coordination", Licence: "AGPL-3.0-or-later",
	},
	{
		// v1.4.3-3 and not v1.4.3-2: its base image is Alpine 3.25 (3.24 for
		// v1.4.3-2), and it is the first tag cut after the weekly scan was
		// repaired. The scan of this image passes.
		Nom: "janus", Image: "ghcr.io/ceffio-suite/janus-gateway:1.4.3-3@sha256:08e93d6185f654bd9d5e9e5a884cbc8748effb62d0ddcda17bc4119c00e97682",
		Module: "internal/talk", Role: "Talk: SFU, media transport", Licence: "GPL-3.0-only",
	},
	{
		// THE CAPTURE IMAGE HAS ITS OWN REPOSITORY (ceffio-suite/ceffio-capture):
		// it carries its own Python stack (WebRTC, whisper) and its own release
		// cycle, independent of the binary's versions. So what is pinned here is
		// an IMAGE version, not the binary's tag — the same rule as janus.
		// PINNED BY DIGEST AS WELL AS BY TAG: the tag says which version, the digest
		// says which bytes. A tag can be moved on the registry; a digest cannot, and
		// this image is the one that validates the room token — the reference has to
		// be as immutable as the guarantee it carries.
		// v0.8.5 and not v0.8.4: the scan refused v0.8.4, whose base image carried
		// the Python 3.12.15 of CVE-2026-115557. v0.8.5 ships 3.12.16 and passes.
		// v0.8.6: the FFmpeg 8.1.1 wheel of av 17.1.0 (v0.8.5) carried two
		// critical CVEs fixed in FFmpeg 9.1: CVE-2026-135736 and CVE-2026-135743.
		// av 19.1.0 (with aiortc 1.16.0, which widens its av bound to <20) ships
		// FFmpeg 9.1 and the weekly scan of v0.8.6 passes.
		Nom: "ceffio-capture", Image: "ghcr.io/ceffio-suite/ceffio-capture:v0.8.6@sha256:96a5796ebcc30c603fa9062cf462412e7539d00acb5dad4ff2a97a58027559a1",
		Module: "internal/capture", Role: "per-participant audio capture and CPU transcription", Licence: "AGPL-3.0-or-later",
	},
	{
		// The recording server is published ONLY with date tags upstream
		// (20261014_095932), never a version number: the project ships it as
		// part of Nextcloud AIO. We pin an exact date rather than "latest" —
		// a floating tag would make an installation non-reproducible, which is
		// the rule this file enforces.
		Nom: "talk-recording", Image: "docker.io/nextcloud/aio-talk-recording:20261218_164617@sha256:7b9337e9834e3c926bd476e39d2845a2e271cd6981c86b0ad00c983bafb6ff3d",
		Module: "internal/recording", Role: "server-side call recording for Talk", Licence: "AGPL-3.0-or-later",
	},
	{
		Nom: "coturn", Image: "docker.io/coturn/coturn:4.19.2@sha256:ccdbc51e6f072130b0fc9eebda21f8d026d0a25581746c52557e887818011a3f",
		Module: "internal/talk", Role: "Talk: TURN/STUN relay", Licence: "BSD-3-Clause",
	},
	{
		Nom: "nats", Image: "docker.io/library/nats:2.15.4@sha256:a12897667ebef56d372cf2d3cc18bdea3491c1af362e641e28668f71e83fe23d",
		Module: "internal/talk", Role: "Talk: signaling messaging", Licence: "Apache-2.0",
	},
	{
		Nom: "openbao", Image: "docker.io/openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908",
		Module: "internal/vault", Role: "secrets vault: centralization, rotation, audit", Licence: "MPL-2.0",
	},
	{
		Nom: "onlyoffice", Image: "docker.io/onlyoffice/documentserver:10.0.0.1@sha256:ca17889f10b11141cc6441836aebdd2835cf3e1b49681b2fd6e155c94b7850b3",
		Module: "internal/office", Role: "document editing", Licence: "AGPL-3.0-or-later",
	},
	{
		Nom: "valkey", Image: "docker.io/valkey/valkey:9.2.2@sha256:1789cb9924bde095461d6d1f4543deefa5929aaff7808a86f4b8f0f275a60b91",
		Module: "internal/data", Role: "cache and shared state", Licence: "BSD-3-Clause",
	},
	{
		// 1.0 CANNOT OPEN A PRE-1.0 STORE: it answers "The data store was
		// created by a Stalwart version prior to 1.0 and cannot be opened by
		// this version". The migration is a separate, offline step with no
		// subcommand of its own: the manifests and the window are described in
		// docs/stalwart-1.0.md, and the plan refuses the bump for a RUNNING
		// component until --allow-major-migration is passed. Bumping this pin
		// without migrating first leaves the mail pod in CrashLoopBackOff.
		//
		// 1.x → 1.x IS MIGRATED IN PLACE: a store created by 1.0.3 and booted
		// on 1.3.1 answers /healthz/live after the server's own migration.
		// The permissions that 1.2 and 1.3 add to the default roles are added
		// by STALWART_UPDATE_ROLE_PERMISSIONS=true, set in the Deployment.
		Nom: "stalwart", Image: "docker.io/stalwartlabs/stalwart:v1.3.1@sha256:da0483a0799aee8ceba5233e85c89ca7aff26ad07c4b14aeab4c56a2e37d402a",
		Module: "internal/mail", Role: "mail: inbound SMTP, IMAP, filters", Licence: "AGPL-3.0-only",
	},
	{
		// The DNS-01 webhook solver, deployed ONLY for providers cert-manager
		// does not know natively. Cloudflare, Route 53, RFC 2136 and acme-dns
		// are handled by the cert-manager binary itself and deploy NOTHING —
		// see EmpreinteWebhook in internal/ingress.
		//
		// THE VERSION IS THE UPSTREAM ONE, verified with `webhook --version`
		// rather than read from a README.
		Nom: "acme-dns-webhook", Image: "ghcr.io/ceffio-suite/acme-dns-webhook:v1.1.3@sha256:332a98ba283a814682e0927678203fe1b887540e44eef77e12a99332a1db0339",
		Module: "internal/ingress", Role: "TLS: DNS-01 solver for out-of-tree DNS hosts (libdns)", Licence: "MIT", Optionnel: true,
	},

	// THE SIGN-IN IN FRONT OF AN ADMINISTRATION INTERFACE.
	//
	// It is pinned like every other image: oauth2-proxy carries the whole
	// authorization decision, and an unpinned tag would let that decision change
	// between two installs of the same Ceffio version.
	{
		Nom: "oauth2-proxy", Image: "quay.io/oauth2-proxy/oauth2-proxy:v7.15.6@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048",
		Module: "internal/modules/longhornui",
		Role:   "Put a single sign-on in front of the Longhorn interface, which has none", Licence: "MIT",
	},

	// THE STATIC SERVER OF THE OPTIONAL "website" MODULE. It serves a handful
	// of embedded files and executes no script, so nginx does the job with the
	// smallest surface available; the module never talks to it beyond HTTP.
	//
	// WHY THE ALPINE VARIANT: the Debian-based tags ship a shell and a package
	// manager the page does not need, and the scanned attack surface of a
	// public-facing container is the whole argument.
	{
		Nom: "nginx", Image: "docker.io/library/nginx:1.31.11-alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8",
		Module: "internal/modules/website",
		Role:   "Serve the static landing page of the optional website module, nothing else", Licence: "BSD-2-Clause",
	},

	// PROJECT MANAGEMENT, the optional "openproject" module.
	//
	// THE -slim VARIANT, which is what the upstream Helm chart and compose files
	// run: web, worker and seeder are separate processes, and the image carries
	// no PostgreSQL or memcached of its own — the suite provides the database.
	// PINNED BY DIGEST: the multi-architecture index of 17.9.8-slim (amd64 and
	// arm64), read from Docker Hub on 2026-11-21.
	//
	// LICENCE: the project README says "the GNU General Public License version
	// 3", with no "or any later version"; GitHub labels it GPL-3.0.
	{
		Nom: "openproject", Image: "docker.io/openproject/openproject:17.9.8-slim@sha256:9555489b1ec84c53275dbf63c4c101e7002222e6f273d7fc10e8ff18f8f726c0",
		Module: "internal/modules/openproject",
		Role:   "Project management: work packages, Gantt charts, boards, time tracking", Licence: "GPL-3.0-only",
	},
}

// Helm charts used by the platform (operators).
var Charts = []Composant{
	{Nom: "cloudnative-pg", Image: "cloudnative-pg:0.29.0", Module: "internal/data",
		Role: "PostgreSQL operator", Licence: "Apache-2.0", Version: "0.29.0"},
	{Nom: "cert-manager", Image: "cert-manager:v1.21.1", Module: "internal/platform",
		Role: "TLS certificate management", Licence: "Apache-2.0", Version: "v1.21.1"},
}

func init() {
	for i := range Registry {
		Registry[i].Version = TagDe(Registry[i].Image)
	}
}

// TagDe exposes tag extraction (also used by `upgrade` to compare
// what runs with the target).
func TagDe(image string) string { return tagDe(image) }

// tagDe extracts the tag from an image reference.
// "docker.io/library/nextcloud:34.0.3" → "34.0.3".
// Returns "" if the image has no tag (thus implicit: latest).
//
// A DIGEST SUFFIX IS NOT A TAG: "repo:v0.8.3@sha256:08a4…" is pinned by tag AND
// by digest, and the version the operator reads is v0.8.3 — not the digest hex.
// The suffix is cut first, so the two pinning modes do not have to exclude each
// other.
func tagDe(image string) string {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	i := strings.LastIndex(image, ":")
	if i < 0 {
		return ""
	}
	tag := image[i+1:]
	if strings.Contains(tag, "/") { // the ':' belongs to the registry (host:port)
		return ""
	}
	return tag
}

// ParNom finds a component.
func ParNom(nom string) (Composant, bool) {
	for _, c := range Registry {
		if c.Nom == nom {
			return c, true
		}
	}
	return Composant{}, false
}

// ImageDe returns the image reference of a registry component.
//
// WHY THIS SINGLE ENTRY POINT: several modules need the VAULT image — not to
// deploy it, but to run a client there whose version must EXACTLY match the
// server's. Two references written in two places diverge at the first update,
// and the divergence shows up as an authentication failure, not as a message
// saying what to fix.
//
// Returns an empty string if the component is unknown: the caller decides
// what to do with it, rather than receiving an invented reference that would
// fail later.
func ImageDe(nom string) string {
	if c, ok := ParNom(nom); ok {
		return c.Image
	}
	return ""
}

// Noms returns the component names, sorted (for display and tests).
func Noms() []string {
	out := make([]string, 0, len(Registry))
	for _, c := range Registry {
		out = append(out, c.Nom)
	}
	sort.Strings(out)
	return out
}

// VerifierCoherence checks that no image follows `latest` nor an implicit
// tag: without a pinned tag, an upgrade is not reproducible.
func VerifierCoherence() []string {
	var problemes []string
	for _, c := range Registry {
		if c.Version == "" {
			problemes = append(problemes,
				fmt.Sprintf("%s: image without an explicit tag (%s) — non-reproducible version", c.Nom, c.Image))
			continue
		}
		if c.Version == "latest" || c.Version == "stable" {
			problemes = append(problemes,
				fmt.Sprintf("%s: floating tag %q — pinned required in production", c.Nom, c.Version))
		}
	}
	return problemes
}

// Comparer indicates, for each component, the installed version and the one
// from the registry. Used by `upgrade` to show what would change.
type Ecart struct {
	Nom       string
	Installee string
	Cible     string
}

// ExtraireImages extracts the versions actually in service from the pod
// images. This is what makes `upgrade` honest: it does not compare two file
// lists, it compares what RUNS with what the code would deploy.
func ExtraireImages(podsJSON string) map[string]string {
	out := map[string]string{}
	// Deliberately tolerant parsing: we look for image/version pairs without
	// depending on a full JSON decoding, because the function is also used on
	// partial outputs.
	for _, ligne := range strings.Split(podsJSON, "\n") {
		ligne = strings.TrimSpace(ligne)
		if ligne == "" {
			continue
		}
		out[ligne] = tagDe(ligne)
	}
	return out
}

// Plateforme lists the components that run on an installation and that CEFFIO
// DOES NOT PIN: their version belongs to the chart or the operator that deploys
// them (Longhorn, cert-manager, CloudNativePG, the AppAPI proxy…), or to this
// very binary (the console).
//
// WHY A SEPARATE LIST AND NOT Registry: `ceffio upgrade` and the deployment
// replay iterate Registry to decide what to move to a pinned version. An entry
// there is a promise — "this is the image Ceffio chose, by digest". Adding these
// would make the upgrade pin images it does not own, against the values of a
// Helm chart it does not control. The SBOM needs them for another reason: an
// operator reading the document must see what actually sits on the machine, not
// only what Ceffio ships.
//
// NO DIGEST, AND THAT IS THE POINT: writing one here would be a claim of control
// Ceffio does not have. The comparison reports what runs, by tag, and reports
// two versions of the same image running at once.
//
// Licences: verified at the source (the project's LICENSE file, or GitHub's
// licence detection) for every entry. NOASSERTION where the source states
// nothing — never the most plausible answer.
var Plateforme = []Composant{
	{Nom: "ceffio", Image: "ghcr.io/ceffio-suite/ceffio", Module: "internal/console", Role: "console", Licence: "AGPL-3.0-or-later"},
	{Nom: "vault-k8s", Image: "docker.io/hashicorp/vault-k8s", Module: "internal/vault", Role: "injecteur de secrets", Licence: "MPL-2.0"},

	// Longhorn: eleven images, one project (Apache-2.0), deployed by the chart
	// of the storage layer.
	{Nom: "longhorn-manager", Image: "docker.io/longhornio/longhorn-manager", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "longhorn-engine", Image: "docker.io/longhornio/longhorn-engine", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "longhorn-instance-manager", Image: "docker.io/longhornio/longhorn-instance-manager", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "longhorn-share-manager", Image: "docker.io/longhornio/longhorn-share-manager", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "longhorn-ui", Image: "docker.io/longhornio/longhorn-ui", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "csi-attacher", Image: "docker.io/longhornio/csi-attacher", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "csi-provisioner", Image: "docker.io/longhornio/csi-provisioner", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "csi-resizer", Image: "docker.io/longhornio/csi-resizer", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "csi-snapshotter", Image: "docker.io/longhornio/csi-snapshotter", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "csi-node-driver-registrar", Image: "docker.io/longhornio/csi-node-driver-registrar", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},
	{Nom: "livenessprobe", Image: "docker.io/longhornio/livenessprobe", Module: "internal/storage", Role: "stockage", Licence: "Apache-2.0"},

	// cert-manager: the chart pins these three, not the version registry.
	{Nom: "cert-manager-controller", Image: "quay.io/jetstack/cert-manager-controller", Module: "internal/ingress", Role: "certificats", Licence: "Apache-2.0"},
	{Nom: "cert-manager-cainjector", Image: "quay.io/jetstack/cert-manager-cainjector", Module: "internal/ingress", Role: "certificats", Licence: "Apache-2.0"},
	{Nom: "cert-manager-webhook", Image: "quay.io/jetstack/cert-manager-webhook", Module: "internal/ingress", Role: "certificats", Licence: "Apache-2.0"},

	// CloudNativePG: the operator, and the PostgreSQL images it runs. The
	// operator's repository is Apache-2.0; PostgreSQL itself is under the
	// PostgreSQL licence, which is what the database is licensed under — the
	// packaging being Apache-2.0 does not relicense the database.
	{Nom: "cloudnative-pg", Image: "ghcr.io/cloudnative-pg/cloudnative-pg", Module: "internal/data", Role: "base de données", Licence: "Apache-2.0"},
	{Nom: "postgresql", Image: "ghcr.io/cloudnative-pg/postgresql", Module: "internal/data", Role: "base de données", Licence: "PostgreSQL"},

	// The AppAPI side: Nextcloud's own services, whose licences are not stated
	// anywhere we could read — NOASSERTION rather than "Nextcloud is AGPL, so
	// this is too".
	{Nom: "harp", Image: "ghcr.io/nextcloud/nextcloud-appapi-harp", Module: "internal/exapps", Role: "appapi", Licence: "NOASSERTION"},
	{Nom: "live-transcription", Image: "ghcr.io/nextcloud-releases/live_transcription", Module: "internal/exapps", Role: "transcription", Licence: "NOASSERTION"},
}

// ComposantBinaire returns THIS binary as a component, and whether that makes
// sense: only a released binary names an image that exists in the registry
// (a development build would name `dev-…`, which nobody can pull).
//
// WHY IT MATTERS: the console, the public-IP reporter and the Talk relay all run
// the SAME image. Without this component, the upgrade plan never compares that
// repository — so `ceffio upgrade` answers "no version drift" while an
// installation keeps running a reporter from three releases ago. That is not a
// hypothetical: it is how the drift was found.
func ComposantBinaire() (Composant, bool) {
	tag := ImageTag()
	if !reRelease.MatchString("v" + tag) {
		return Composant{}, false
	}
	return Composant{
		Nom:     "ceffio",
		Image:   "ghcr.io/ceffio-suite/ceffio:" + tag,
		Module:  "internal/console",
		Role:    "console, relais et rapporteur d'IP",
		Version: tag,
		Licence: "AGPL-3.0-or-later",
	}, true
}

// Image returns the pinned reference (tag AND digest) of a component.
//
// WHY IT PANICS: the caller is a module that has just been rewritten to ask
// instead of carrying its own copy. A name that does not exist is a programming
// error, and a package that panics at init is caught by the first test that
// imports it — whereas an empty image would deploy nothing and say nothing.
//
// WHY IT EXISTS AT ALL: ten modules carried their own image constant
// (files.nextcloudImage, identity.keycloakImage…), so the registry described
// versions the deployment never used. An upgrade moved the registry, compared
// the registry, and left the cluster on the old image — reported afterwards as
// "still on 26.7.3 (target 26.8.2)". One source, or none.
func Image(nom string) string {
	for _, c := range Registry {
		if c.Nom == nom {
			return c.Image
		}
	}
	panic("version.Image: composant inconnu : " + nom)
}
